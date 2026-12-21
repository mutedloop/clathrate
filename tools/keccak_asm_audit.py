# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Audit release `keccak_f1600` machine code across `x86_64`, `aarch64`, and `thumbv7em-none-eabihf`.

Inspects compiled `clathrate-core` release object files (`--emit=obj -C codegen-units=1`) with
`llvm-objdump` (`--syms`, `--disassemble`, `--reloc`) to verify `SIDE-01` / `#7` machine-code
properties for the active Rust/LLVM toolchain:

  1. Symbol & boundary check:
     - Exactly one `keccak_f1600` function symbol exists in `clathrate_core` (`v0` or legacy
       mangling), with a non-empty instruction stream and no external/indirect calls (`call`,
       `bl`, `blr`, `blx`) or jump tables (`tbb`, `tbh`, indirect `jmp`/`br`).
  2. Conditional-branch & predication policy:
     - Forbids all forward conditional branches (including compiler-inserted `panic_bounds_check`
       branches), `cbz`/`cbnz`/`tbz`/`tbnz`, `x86_64` `cmov*`/`set*`, and `aarch64` `csel*`/`cset*`.
     - Expects one backward loop edge on 64-bit targets and up to two on Thumb (`jne`/`jnz` on `x86_64`, `b.ne`/`bne` on
       `aarch64`, `bne`/`bne.w` on `thumbv7em-none-eabihf`) corresponding to the public `24`-round
       `RC` counter and, on 32-bit Thumb-2 when LLVM partially unrolls `Rho + Pi`, the public
       `Rho + Pi` loop counter.
     - On 32-bit `thumbv7em-none-eabihf`, permits Thumb-2 `it ne` + register-to-register `movne`
       only when predicated on `tst`/`tst.w <reg>, #0x20` testing bit 5 of an untainted public
       `RHO[t]` rotation constant, recording the count explicitly as a target/LLVM lowering note.
  3. Conservative secret-taint dataflow check over GPRs & stack spill slots:
     - Marks all `64`-bit lane loads from `state: &mut [u64; 25]` as `SECRET`, propagates taint
       across ALU/shift operations and stack spills, and fails closed if any `SECRET`-tainted
       register ever reaches:
         (a) a memory effective address (`base` or `index` register),
         (b) a flag-setting comparison/test (`cmp*`, `tst*`) feeding a branch or `it` block, or
         (c) a variable shift/rotate count register.

Scope limits (documented per `#7` / `SIDE-01`):
  - Results apply only to the inspected target triples, optimization profile (`release`), and
    `rustc` / `LLVM` version; upgrading `rustc` / `LLVM` can alter loop unrolling or instruction
    selection and must re-run this gate in CI.
  - Static instruction inspection does NOT prove constant-time execution on silicon with
    data-dependent multiplier/barrel-shifter timing, speculative memory disambiguation, cache
    bank conflicts, register-file power leakage, or electromagnetic (EM/DPA) side channels.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


DEFAULT_TARGETS: tuple[str, ...] = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "thumbv7em-none-eabihf",
)

# Abstract taint lattice for `keccak_f1600` GPRs and constant-offset stack slots.
TAINT_PUBLIC = "PUBLIC"
TAINT_RODATA_PTR = "RODATA_PTR"
TAINT_STATE_PTR = "STATE_PTR"
TAINT_STACK_PTR = "STACK_PTR"
TAINT_SECRET = "SECRET"


@dataclass(frozen=True)
class DisasmInsn:
    addr: int
    mnemonic: str
    operands: str
    relocs: tuple[str, ...]
    raw_line: str


def _join_taint(a: str, b: str) -> str:
    if a == b:
        return a
    if TAINT_SECRET in (a, b):
        return TAINT_SECRET
    return TAINT_PUBLIC


def _detect_arch(target_triple: str) -> str:
    if target_triple.startswith("x86_64"):
        return "x86_64"
    if target_triple.startswith("aarch64"):
        return "aarch64"
    if target_triple.startswith(("thumbv7", "thumbv6", "thumbv8")):
        return "thumb"
    raise RuntimeError(f"unsupported target architecture for keccak_f1600 audit: {target_triple!r}")


def find_llvm_objdump(explicit_path: str | None = None) -> str:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    else:
        rustc_bin = shutil.which("rustc")
        if rustc_bin:
            sysroot = subprocess.check_output(
                [rustc_bin, "--print", "sysroot"], text=True
            ).strip()
            host_v = subprocess.check_output([rustc_bin, "-vV"], text=True)
            m_host = re.search(r"^host:\s+(\S+)$", host_v, re.M)
            if m_host:
                exe = "llvm-objdump.exe" if os.name == "nt" else "llvm-objdump"
                candidates.append(
                    Path(sysroot) / "lib" / "rustlib" / m_host.group(1) / "bin" / exe
                )
        for name in (
            "llvm-objdump",
            "llvm-objdump-21",
            "llvm-objdump-20",
            "llvm-objdump-19",
            "llvm-objdump-18",
            "rust-objdump",
            "objdump",
        ):
            found = shutil.which(name)
            if found:
                candidates.append(Path(found))

    for cand in candidates:
        if not cand.is_file():
            continue
        res = subprocess.run(
            [str(cand), "--version"], capture_output=True, text=True, check=False
        )
        if res.returncode == 0 and "llvm" in res.stdout.lower():
            return str(cand)

    raise RuntimeError(
        "multi-target llvm-objdump not found; install via `rustup component add llvm-tools-preview` "
        "or pass `--objdump <path>`"
    )


def _target_has_prebuilt_core(rustc_bin: str, target_triple: str) -> bool:
    res = subprocess.run(
        [rustc_bin, "--print", "target-libdir", "--target", target_triple],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return False
    libdir = Path(res.stdout.strip())
    return libdir.is_dir() and any(libdir.glob("libcore-*.rlib"))


def build_core_release_object(
    repo_root: Path,
    target_triple: str,
    target_dir: Path,
    *,
    allow_build_std: bool = False,
) -> Path:
    cargo_bin = shutil.which("cargo")
    rustc_bin = shutil.which("rustc")
    if not cargo_bin or not rustc_bin:
        raise RuntimeError("cargo and rustc are required in PATH")

    env = os.environ.copy()
    cmd = [cargo_bin, "rustc", "--locked", "--message-format=json"]
    if not _target_has_prebuilt_core(rustc_bin, target_triple):
        if not allow_build_std:
            raise RuntimeError(
                f"target {target_triple!r} is not installed; run `rustup target add {target_triple}` "
                f"(or pass `--allow-build-std` when `rust-src` is installed)"
            )
        cmd.append("-Zbuild-std=core")
        env["RUSTC_BOOTSTRAP"] = "1"

    cmd.extend(
        [
            "-p",
            "clathrate-core",
            "--release",
            "--target",
            target_triple,
            "--target-dir",
            str(target_dir),
            "--",
            "--emit=obj",
            "-C",
            "codegen-units=1",
        ]
    )

    res = subprocess.run(cmd, cwd=repo_root, env=env, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(
            f"cargo rustc failed for {target_triple} (exit={res.returncode}):\n{res.stderr.strip()}"
        )

    artifact_dirs: list[Path] = []
    expected_stem_hashes: set[str] = set()
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == "clathrate_core":
            for fn in msg.get("filenames", []):
                fp = Path(fn)
                artifact_dirs.append(fp.parent)
                m_hash = re.search(r"clathrate_core-([0-9a-f]+)\.", fp.name)
                if m_hash:
                    expected_stem_hashes.add(m_hash.group(1))

    candidates: list[Path] = []
    for d in artifact_dirs:
        for obj in d.glob("clathrate_core-*.o"):
            if not expected_stem_hashes or any(h in obj.name for h in expected_stem_hashes):
                candidates.append(obj)
    if not candidates:
        search_root = target_dir / target_triple / "release"
        for obj in search_root.rglob("clathrate_core-*.o"):
            if not expected_stem_hashes or any(h in obj.name for h in expected_stem_hashes):
                candidates.append(obj)

    unique_objs = sorted({c.resolve() for c in candidates})
    if len(unique_objs) != 1:
        raise RuntimeError(
            f"expected exactly 1 clathrate_core release .o for {target_triple}, found {unique_objs}"
        )
    return unique_objs[0]


def find_keccak_symbol(objdump_bin: str, obj_path: Path) -> str:
    res = subprocess.run(
        [objdump_bin, "--syms", str(obj_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    matches: list[str] = []
    for line in res.stdout.splitlines():
        # Match function symbols (`F` in ELF/Mach-O or `(ty  20)` in Windows COFF)
        if not re.search(r"(?:\bF\b|\(ty\s+20\))", line):
            continue
        sym = line.split()[-1]
        if re.search(r"14clathrate_core12keccak_f1600", sym):
            matches.append(sym)
    unique = sorted(set(matches))
    if len(unique) != 1:
        raise RuntimeError(
            f"expected exactly 1 keccak_f1600 function symbol in {obj_path.name}, found {unique}"
        )
    return unique[0]


def disassemble_symbol(objdump_bin: str, obj_path: Path, symbol: str) -> str:
    cmd = [
        objdump_bin,
        "--disassemble",
        "--reloc",
        "--x86-asm-syntax=att",
        f"--disassemble-symbols={symbol}",
        str(obj_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return res.stdout


def parse_objdump_disassembly(disasm_text: str) -> list[DisasmInsn]:
    insns: list[DisasmInsn] = []
    pending_addr: int | None = None
    pending_mnem = ""
    pending_ops = ""
    pending_raw = ""
    pending_relocs: list[str] = []

    insn_re = re.compile(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2,8}[ ]*)+\t(\S+)(?:\t(.*))?$")
    reloc_re = re.compile(r"^\s*[0-9a-f]+:\s+((?:R_|ARM64_RELOC_|IMAGE_REL_|X86_64_RELOC_).*)$")

    def _flush() -> None:
        nonlocal pending_addr, pending_mnem, pending_ops, pending_raw, pending_relocs
        if pending_addr is not None:
            # Strip trailing disassembler annotations (`# 0x...`, `; ...`, `@ ...`, `// ...`)
            # without stripping ARM/Thumb `#imm` immediate operands (`r1, #0x20`).
            clean_ops = re.split(
                r"\s+(?:;|@|//|#\s+0x)", pending_ops, maxsplit=1
            )[0].strip()
            insns.append(
                DisasmInsn(
                    addr=pending_addr,
                    mnemonic=pending_mnem.lower(),
                    operands=clean_ops,
                    relocs=tuple(pending_relocs),
                    raw_line=pending_raw,
                )
            )
            pending_addr = None
            pending_relocs = []

    for line in disasm_text.splitlines():
        m_i = insn_re.match(line)
        if m_i:
            _flush()
            pending_addr = int(m_i.group(1), 16)
            pending_mnem = m_i.group(2)
            pending_ops = m_i.group(3) or ""
            pending_raw = line.strip()
            continue
        if pending_addr is not None:
            m_r = reloc_re.match(line)
            if m_r:
                pending_relocs.append(m_r.group(1).strip())
                continue
        if re.match(r"^\s*[0-9a-fA-F]+:", line) or line.strip() == "...":
            raise RuntimeError(f"unparsed disassembly: {line.strip()}")
    _flush()
    return insns


def _norm_x86_reg(tok: str) -> str:
    r = tok.strip().lstrip("%*").lower()
    aliases = {
        "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
        "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
        "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
        "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
        "esi": "rsi", "si": "rsi", "sil": "rsi",
        "edi": "rdi", "di": "rdi", "dil": "rdi",
        "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
        "esp": "rsp", "sp": "rsp", "spl": "rsp",
    }
    if r in aliases:
        return aliases[r]
    m = re.fullmatch(r"(r(?:8|9|1[0-5]))(?:[dwb])?", r)
    if m:
        return m.group(1)
    return r


def _norm_aarch64_reg(tok: str) -> str:
    r = tok.strip().rstrip("!").lower()
    if r in ("xzr", "wzr"):
        return "xzr"
    if r in ("sp", "wsp"):
        return "sp"
    if r == "lr":
        return "x30"
    if r == "fp":
        return "x29"
    m = re.fullmatch(r"[wx]([0-9]|[12][0-9]|30)", r)
    if m:
        return f"x{m.group(1)}"
    return r


def _norm_thumb_reg(tok: str) -> str:
    r = tok.strip().rstrip("!").lower()
    aliases = {"ip": "r12", "fp": "r11", "sb": "r9", "sl": "r10"}
    return aliases.get(r, r)


def _split_top_operands(ops: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in ops:
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return [x for x in out if x]


def _parse_int_literal(s: str) -> int | None:
    t = s.strip().lstrip("#$")
    if not t:
        return None
    try:
        return int(t, 0)
    except ValueError:
        return None


def _parse_branch_target_addr(ops: str) -> int | None:
    m = re.match(r"^(?:0x)?([0-9a-f]+)\b", ops.strip())
    return int(m.group(1), 16) if m else None


def _audit_x86_64(insns: list[DisasmInsn], target_triple: str) -> dict[str, object]:
    start_addr = insns[0].addr
    end_addr = insns[-1].addr
    loop_backedges: list[str] = []
    indexed_mem_ops: list[str] = []

    entry_reg = "rcx" if "windows" in target_triple else "rdi"
    init_regs: dict[str, str] = {entry_reg: TAINT_STATE_PTR, "rsp": TAINT_STACK_PTR}

    in_regs: list[dict[str, str]] = [dict(init_regs) if i == 0 else {} for i in range(len(insns))]
    in_stack: list[dict[int, str]] = [{} for _ in range(len(insns))]
    in_flags: list[str] = [TAINT_PUBLIC for _ in range(len(insns))]
    addr_to_idx = {ins.addr: idx for idx, ins in enumerate(insns)}

    def _parse_mem_x86(op: str) -> tuple[int, str | None, str | None] | None:
        m = re.fullmatch(r"([+-]?(?:0x[0-9a-fA-F]+|\d+))?\(([^)]*)\)", op.strip())
        if not m:
            return None
        disp = int(m.group(1), 0) if m.group(1) else 0
        parts = [p.strip() for p in m.group(2).split(",")]
        base = _norm_x86_reg(parts[0]) if parts and parts[0] else None
        idx = _norm_x86_reg(parts[1]) if len(parts) >= 2 and parts[1] else None
        return disp, base, idx

    # Static control-flow & opcode screen first
    for ins in insns:
        mn = ins.mnemonic
        if mn.startswith(("call", "cmov", "set", "loop")):
            raise RuntimeError(
                f"[{target_triple}] forbidden conditional/call instruction at 0x{ins.addr:x}: {ins.raw_line}"
            )
        if mn.startswith("j"):
            tgt = _parse_branch_target_addr(ins.operands)
            if mn not in ("jne", "jnz") or tgt is None or not (start_addr <= tgt < ins.addr <= end_addr):
                raise RuntimeError(
                    f"[{target_triple}] unexpected branch instruction at 0x{ins.addr:x}: {ins.raw_line}"
                )
            loop_backedges.append(f"0x{ins.addr:x}->0x{tgt:x}")

    if len(loop_backedges) != 1:
        raise RuntimeError(
            f"[{target_triple}] expected one round loop in keccak_f1600, found {loop_backedges}"
        )
    if insns[-1].mnemonic not in ("ret", "retq"):
        raise RuntimeError(f"[{target_triple}] unexpected epilogue instruction: {insns[-1].raw_line}")

    # Fixed-point abstract secret-taint propagation across basic blocks
    changed = True
    rounds = 0
    while changed:
        changed = False
        rounds += 1
        if rounds > 16:
            raise RuntimeError(f"[{target_triple}] taint fixed-point failed to converge")

        for idx, ins in enumerate(insns):
            regs = dict(in_regs[idx])
            stack = dict(in_stack[idx])
            flags = in_flags[idx]
            mn = ins.mnemonic
            ops = _split_top_operands(ins.operands)

            def _reg_taint(r: str | None) -> str:
                if r is None or r == "rip":
                    return TAINT_PUBLIC
                return regs.get(r, TAINT_PUBLIC)

            def _eval_operand(op: str, *, is_lea: bool = False) -> str:
                mem = _parse_mem_x86(op)
                if mem is not None:
                    disp, base, index = mem
                    bt = _reg_taint(base)
                    it = _reg_taint(index)
                    if TAINT_SECRET in (bt, it):
                        raise RuntimeError(
                            f"[{target_triple}] SECRET-indexed memory address at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    if index is not None and not mn.startswith("nop"):
                        entry = f"0x{ins.addr:x}: {mn} {ins.operands}"
                        if entry not in indexed_mem_ops:
                            indexed_mem_ops.append(entry)
                    if is_lea:
                        if base == "rip" and ins.relocs:
                            return TAINT_RODATA_PTR
                        if TAINT_STATE_PTR in (bt, it):
                            return TAINT_STATE_PTR
                        if TAINT_RODATA_PTR in (bt, it):
                            return TAINT_RODATA_PTR
                        return TAINT_PUBLIC
                    if base == "rsp" and index is None:
                        return stack.get(disp, TAINT_PUBLIC)
                    if base == "rip" or TAINT_RODATA_PTR in (bt, it):
                        return TAINT_PUBLIC
                    if TAINT_STATE_PTR in (bt, it):
                        return TAINT_SECRET
                    return TAINT_SECRET
                if op.startswith("$"):
                    return TAINT_PUBLIC
                if op.startswith("%"):
                    return _reg_taint(_norm_x86_reg(op))
                return TAINT_PUBLIC

            def _write_operand(op: str, val: str) -> None:
                mem = _parse_mem_x86(op)
                if mem is not None:
                    disp, base, index = mem
                    if TAINT_SECRET in (_reg_taint(base), _reg_taint(index)):
                        raise RuntimeError(
                            f"[{target_triple}] SECRET-indexed memory store at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    if base == "rsp" and index is None:
                        stack[disp] = val
                    return
                if op.startswith("%"):
                    regs[_norm_x86_reg(op)] = val

            if mn.startswith("nop") or mn in ("pushq", "popq", "ret", "retq"):
                pass
            elif mn.startswith("lea") and len(ops) == 2:
                _write_operand(ops[1], _eval_operand(ops[0], is_lea=True))
            elif mn.startswith("mov") and len(ops) == 2:
                _write_operand(ops[1], _eval_operand(ops[0]))
            elif mn.startswith("xor") and len(ops) == 2 and ops[0] == ops[1] and ops[0].startswith("%"):
                _write_operand(ops[1], TAINT_PUBLIC)
                flags = TAINT_PUBLIC
            elif mn.startswith(("cmp", "test")) and len(ops) == 2:
                flags = _join_taint(_eval_operand(ops[0]), _eval_operand(ops[1]))
                if flags == TAINT_SECRET:
                    raise RuntimeError(
                        f"[{target_triple}] SECRET-dependent comparison/test at 0x{ins.addr:x}: {ins.raw_line}"
                    )
            elif mn.startswith(("rol", "ror", "shl", "shr", "sal", "sar")):
                if len(ops) == 2:
                    cnt_t = _eval_operand(ops[0])
                    if cnt_t == TAINT_SECRET:
                        raise RuntimeError(
                            f"[{target_triple}] SECRET shift/rotate count at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    dst_t = _join_taint(cnt_t, _eval_operand(ops[1]))
                    _write_operand(ops[1], TAINT_SECRET if dst_t == TAINT_SECRET else TAINT_PUBLIC)
                elif len(ops) == 1:
                    dst_t = _eval_operand(ops[0])
                    _write_operand(ops[0], TAINT_SECRET if dst_t == TAINT_SECRET else TAINT_PUBLIC)
            elif mn.startswith(("not", "neg", "inc", "dec")) and len(ops) == 1:
                dst_t = _eval_operand(ops[0])
                _write_operand(ops[0], dst_t)
                flags = dst_t
            elif mn.startswith(("xor", "and", "or", "add", "sub")) and len(ops) == 2:
                src_t = _eval_operand(ops[0])
                dst_old = _eval_operand(ops[1])
                if ops[1] == "%rsp":
                    _write_operand(ops[1], TAINT_STACK_PTR)
                else:
                    merged = _join_taint(src_t, dst_old)
                    if mn.startswith(("add", "sub")) and TAINT_SECRET not in (src_t, dst_old):
                        if TAINT_STATE_PTR in (src_t, dst_old):
                            merged = TAINT_STATE_PTR
                        elif TAINT_RODATA_PTR in (src_t, dst_old):
                            merged = TAINT_RODATA_PTR
                    _write_operand(ops[1], merged)
                    flags = merged
            elif mn in ("jne", "jnz"):
                if flags == TAINT_SECRET:
                    raise RuntimeError(
                        f"[{target_triple}] SECRET-dependent conditional branch at 0x{ins.addr:x}: {ins.raw_line}"
                    )
                tgt = _parse_branch_target_addr(ins.operands)
                if tgt is None or tgt not in addr_to_idx:
                    raise RuntimeError(f"invalid loop target: {ins.raw_line}")
                succs = [addr_to_idx[tgt]] + ([idx + 1] if idx + 1 < len(insns) else [])
                for s_idx in succs:
                    for rk, rv in regs.items():
                        prev = in_regs[s_idx].get(rk)
                        joined = rv if prev is None else _join_taint(prev, rv)
                        if joined != prev:
                            in_regs[s_idx][rk] = joined
                            changed = True
                    for sk, sv in stack.items():
                        prev_s = in_stack[s_idx].get(sk)
                        joined_s = sv if prev_s is None else _join_taint(prev_s, sv)
                        if joined_s != prev_s:
                            in_stack[s_idx][sk] = joined_s
                            changed = True
                    joined_f = _join_taint(in_flags[s_idx], flags)
                    if joined_f != in_flags[s_idx]:
                        in_flags[s_idx] = joined_f
                        changed = True
                continue
            else:
                raise RuntimeError(f"[{target_triple}] unsupported instruction: {ins.raw_line}")

            if idx + 1 < len(insns) and mn not in ("ret", "retq"):
                s_idx = idx + 1
                for rk, rv in regs.items():
                    prev = in_regs[s_idx].get(rk)
                    joined = rv if prev is None else _join_taint(prev, rv)
                    if joined != prev:
                        in_regs[s_idx][rk] = joined
                        changed = True
                for sk, sv in stack.items():
                    prev_s = in_stack[s_idx].get(sk)
                    joined_s = sv if prev_s is None else _join_taint(prev_s, sv)
                    if joined_s != prev_s:
                        in_stack[s_idx][sk] = joined_s
                        changed = True
                joined_f = _join_taint(in_flags[s_idx], flags)
                if joined_f != in_flags[s_idx]:
                    in_flags[s_idx] = joined_f
                    changed = True

    return {
        "target": target_triple,
        "arch": "x86_64",
        "instruction_count": len(insns),
        "loop_backedges": loop_backedges,
        "thumb_public_rho_it_moves": 0,
        "indexed_mem_ops": indexed_mem_ops,
    }


def _audit_aarch64(insns: list[DisasmInsn], target_triple: str) -> dict[str, object]:
    start_addr = insns[0].addr
    end_addr = insns[-1].addr
    loop_backedges: list[str] = []
    indexed_mem_ops: list[str] = []

    forbidden_prefixes = ("cbz", "cbnz", "tbz", "tbnz", "csel", "csinc", "csinv", "csneg", "cset", "cinc", "cinv", "cneg", "ccmp", "ccmn")
    for ins in insns:
        mn = ins.mnemonic
        if mn in ("bl", "blr", "br", "b") or mn.startswith(forbidden_prefixes):
            raise RuntimeError(
                f"[{target_triple}] forbidden branch/select/call instruction at 0x{ins.addr:x}: {ins.raw_line}"
            )
        if mn.startswith("b.") or mn in ("bne", "beq"):
            tgt = _parse_branch_target_addr(ins.operands)
            if mn not in ("b.ne", "bne") or tgt is None or not (start_addr <= tgt < ins.addr <= end_addr):
                raise RuntimeError(
                    f"[{target_triple}] unexpected conditional branch at 0x{ins.addr:x}: {ins.raw_line}"
                )
            loop_backedges.append(f"0x{ins.addr:x}->0x{tgt:x}")

    if len(loop_backedges) != 1:
        raise RuntimeError(
            f"[{target_triple}] expected one round loop in keccak_f1600, found {loop_backedges}"
        )
    if insns[-1].mnemonic != "ret":
        raise RuntimeError(f"[{target_triple}] unexpected epilogue instruction: {insns[-1].raw_line}")

    init_regs: dict[str, str] = {"x0": TAINT_STATE_PTR, "sp": TAINT_STACK_PTR}
    in_regs: list[dict[str, str]] = [dict(init_regs) if i == 0 else {} for i in range(len(insns))]
    in_stack: list[dict[int, str]] = [{} for _ in range(len(insns))]
    in_flags: list[str] = [TAINT_PUBLIC for _ in range(len(insns))]
    addr_to_idx = {ins.addr: idx for idx, ins in enumerate(insns)}

    def _parse_arm_mem(ops_list: list[str]) -> tuple[list[str], str, str | None, int | None] | None:
        for i, tok in enumerate(ops_list):
            if tok.startswith("["):
                bracket = ", ".join(ops_list[i:])
                m = re.match(r"^\[([^\]]+)\]", bracket)
                if not m:
                    return None
                inner = [p.strip() for p in m.group(1).split(",")]
                base = _norm_aarch64_reg(inner[0])
                idx_reg: str | None = None
                disp: int | None = 0
                if len(inner) >= 2:
                    imm = _parse_int_literal(inner[1])
                    if imm is not None:
                        disp = imm
                    else:
                        idx_reg = _norm_aarch64_reg(inner[1].split()[0])
                        disp = None
                reg_ops = [_norm_aarch64_reg(x) for x in ops_list[:i]]
                return reg_ops, base, idx_reg, disp
        return None

    changed = True
    rounds = 0
    while changed:
        changed = False
        rounds += 1
        if rounds > 16:
            raise RuntimeError(f"[{target_triple}] taint fixed-point failed to converge")

        for idx, ins in enumerate(insns):
            regs = dict(in_regs[idx])
            stack = dict(in_stack[idx])
            flags = in_flags[idx]
            mn = ins.mnemonic
            ops = _split_top_operands(ins.operands)

            def _rt(r: str | None) -> str:
                if r is None or r == "xzr":
                    return TAINT_PUBLIC
                return regs.get(r, TAINT_PUBLIC)

            if mn == "adrp" and len(ops) >= 1:
                regs[_norm_aarch64_reg(ops[0])] = TAINT_RODATA_PTR
            elif mn.startswith(("ldp", "ldr", "ldur")):
                mem = _parse_arm_mem(ops)
                if mem is not None:
                    dst_regs, base, idx_reg, disp = mem
                    bt, it = _rt(base), _rt(idx_reg)
                    if TAINT_SECRET in (bt, it):
                        raise RuntimeError(
                            f"[{target_triple}] SECRET-indexed memory load at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    if idx_reg is not None:
                        entry = f"0x{ins.addr:x}: {mn} {ins.operands}"
                        if entry not in indexed_mem_ops:
                            indexed_mem_ops.append(entry)
                    for off_i, dr in enumerate(dst_regs):
                        if base == "sp" and disp is not None:
                            val = stack.get(disp + off_i * 8, TAINT_PUBLIC)
                        elif bt == TAINT_RODATA_PTR:
                            val = TAINT_PUBLIC
                        else:
                            val = TAINT_SECRET
                        regs[dr] = val
            elif mn.startswith(("stp", "str", "stur")):
                mem = _parse_arm_mem(ops)
                if mem is not None:
                    src_regs, base, idx_reg, disp = mem
                    if TAINT_SECRET in (_rt(base), _rt(idx_reg)):
                        raise RuntimeError(
                            f"[{target_triple}] SECRET-indexed memory store at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    if base == "sp" and disp is not None:
                        for off_i, sr in enumerate(src_regs):
                            stack[disp + off_i * 8] = _rt(sr)
            elif mn in ("cmp", "cmn", "tst") and len(ops) >= 2:
                t0 = _rt(_norm_aarch64_reg(ops[0]))
                t1 = TAINT_PUBLIC if _parse_int_literal(ops[1]) is not None else _rt(_norm_aarch64_reg(ops[1].split()[0]))
                flags = _join_taint(t0, t1)
                if flags == TAINT_SECRET:
                    raise RuntimeError(
                        f"[{target_triple}] SECRET-dependent comparison/test at 0x{ins.addr:x}: {ins.raw_line}"
                    )
            elif mn in ("mov", "movz", "movk", "mvn") and len(ops) >= 2:
                dst = _norm_aarch64_reg(ops[0])
                if _parse_int_literal(ops[1]) is not None:
                    regs[dst] = _rt(dst) if mn == "movk" else TAINT_PUBLIC
                else:
                    regs[dst] = _rt(_norm_aarch64_reg(ops[1]))
            elif mn in ("ror", "lsl", "lsr", "asr") and len(ops) >= 3:
                dst = _norm_aarch64_reg(ops[0])
                src = _rt(_norm_aarch64_reg(ops[1]))
                if _parse_int_literal(ops[2]) is None:
                    cnt_t = _rt(_norm_aarch64_reg(ops[2]))
                    if cnt_t == TAINT_SECRET:
                        raise RuntimeError(
                            f"[{target_triple}] SECRET shift/rotate count at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    src = _join_taint(src, cnt_t)
                regs[dst] = TAINT_SECRET if src == TAINT_SECRET else TAINT_PUBLIC
            elif mn in ("add", "adds", "sub", "subs", "eor", "bic", "bics", "orr", "orn", "eon", "and", "ands") and len(ops) >= 3:
                dst = _norm_aarch64_reg(ops[0])
                s1 = _rt(_norm_aarch64_reg(ops[1]))
                s2 = TAINT_PUBLIC if _parse_int_literal(ops[2]) is not None else _rt(_norm_aarch64_reg(ops[2].split()[0]))
                if dst == "sp":
                    regs[dst] = TAINT_STACK_PTR
                else:
                    merged = _join_taint(s1, s2)
                    if mn in ("add", "sub") and TAINT_SECRET not in (s1, s2):
                        if TAINT_RODATA_PTR in (s1, s2) or ins.relocs:
                            merged = TAINT_RODATA_PTR
                        elif TAINT_STATE_PTR in (s1, s2):
                            merged = TAINT_STATE_PTR
                    regs[dst] = merged
                    if mn.endswith("s"):
                        flags = merged
            elif mn in ("b.ne", "bne"):
                if flags == TAINT_SECRET:
                    raise RuntimeError(
                        f"[{target_triple}] SECRET-dependent conditional branch at 0x{ins.addr:x}: {ins.raw_line}"
                    )
                tgt = _parse_branch_target_addr(ins.operands)
                if tgt is None or tgt not in addr_to_idx:
                    raise RuntimeError(f"invalid loop target: {ins.raw_line}")
                for s_idx in [addr_to_idx[tgt]] + ([idx + 1] if idx + 1 < len(insns) else []):
                    for rk, rv in regs.items():
                        prev = in_regs[s_idx].get(rk)
                        joined = rv if prev is None else _join_taint(prev, rv)
                        if joined != prev:
                            in_regs[s_idx][rk] = joined
                            changed = True
                    for sk, sv in stack.items():
                        prev_s = in_stack[s_idx].get(sk)
                        joined_s = sv if prev_s is None else _join_taint(prev_s, sv)
                        if joined_s != prev_s:
                            in_stack[s_idx][sk] = joined_s
                            changed = True
                    joined_f = _join_taint(in_flags[s_idx], flags)
                    if joined_f != in_flags[s_idx]:
                        in_flags[s_idx] = joined_f
                        changed = True
                continue
            elif mn != "ret":
                raise RuntimeError(f"[{target_triple}] unsupported instruction: {ins.raw_line}")

            if idx + 1 < len(insns) and mn != "ret":
                s_idx = idx + 1
                for rk, rv in regs.items():
                    prev = in_regs[s_idx].get(rk)
                    joined = rv if prev is None else _join_taint(prev, rv)
                    if joined != prev:
                        in_regs[s_idx][rk] = joined
                        changed = True
                for sk, sv in stack.items():
                    prev_s = in_stack[s_idx].get(sk)
                    joined_s = sv if prev_s is None else _join_taint(prev_s, sv)
                    if joined_s != prev_s:
                        in_stack[s_idx][sk] = joined_s
                        changed = True
                joined_f = _join_taint(in_flags[s_idx], flags)
                if joined_f != in_flags[s_idx]:
                    in_flags[s_idx] = joined_f
                    changed = True

    return {
        "target": target_triple,
        "arch": "aarch64",
        "instruction_count": len(insns),
        "loop_backedges": loop_backedges,
        "thumb_public_rho_it_moves": 0,
        "indexed_mem_ops": indexed_mem_ops,
    }


def _audit_thumb(insns: list[DisasmInsn], target_triple: str) -> dict[str, object]:
    start_addr = insns[0].addr
    end_addr = insns[-1].addr
    loop_backedges: list[str] = []
    indexed_mem_ops: list[str] = []
    thumb_it_moves = 0

    for idx, ins in enumerate(insns):
        mn = ins.mnemonic
        if mn in ("bl", "blx", "tbb", "tbh", "cbz", "cbnz") or (
            mn == "bx" and ins.operands.strip().lower() != "lr"
        ):
            raise RuntimeError(
                f"[{target_triple}] forbidden branch/table/call instruction at 0x{ins.addr:x}: {ins.raw_line}"
            )
        if mn.startswith("it"):
            if mn != "it" or ins.operands.strip().lower() != "ne":
                raise RuntimeError(
                    f"[{target_triple}] unexpected Thumb-2 IT block `{mn} {ins.operands}` at 0x{ins.addr:x}"
                )
            if idx + 1 >= len(insns) or insns[idx + 1].mnemonic not in ("movne", "movne.w"):
                raise RuntimeError(
                    f"[{target_triple}] Thumb-2 `it ne` at 0x{ins.addr:x} not followed by register `movne`"
                )
            thumb_it_moves += 1
        elif mn.startswith("b") and not mn.startswith(("bic", "bfi", "bfc", "bx")):
            tgt = _parse_branch_target_addr(ins.operands)
            if mn not in ("bne", "bne.w") or tgt is None or not (start_addr <= tgt < ins.addr <= end_addr):
                raise RuntimeError(
                    f"[{target_triple}] unexpected conditional branch at 0x{ins.addr:x}: {ins.raw_line}"
                )
            loop_backedges.append(f"0x{ins.addr:x}->0x{tgt:x}")

    if not (1 <= len(loop_backedges) <= 2):
        raise RuntimeError(
            f"[{target_triple}] expected 1..=2 public loop back-edges in keccak_f1600, found {loop_backedges}"
        )

    init_regs: dict[str, str] = {"r0": TAINT_STATE_PTR, "sp": TAINT_STACK_PTR}
    in_regs: list[dict[str, str]] = [dict(init_regs) if i == 0 else {} for i in range(len(insns))]
    in_stack: list[dict[int, str]] = [{} for _ in range(len(insns))]
    # Track `(flags_taint, is_rho_bit5_test)` across instructions (`None` = unvisited)
    in_flags: list[tuple[str, bool] | None] = [(TAINT_PUBLIC, False)] + [
        None for _ in range(len(insns) - 1)
    ]
    addr_to_idx = {ins.addr: idx for idx, ins in enumerate(insns)}

    def _parse_thumb_mem(ops_list: list[str]) -> tuple[list[str], str, str | None, int | None] | None:
        for i, tok in enumerate(ops_list):
            if tok.startswith("["):
                bracket = ", ".join(ops_list[i:])
                m = re.match(r"^\[([^\]]+)\]", bracket)
                if not m:
                    return None
                inner = [p.strip() for p in m.group(1).split(",")]
                base = _norm_thumb_reg(inner[0])
                idx_reg: str | None = None
                disp: int | None = 0
                if len(inner) >= 2:
                    imm = _parse_int_literal(inner[1])
                    if imm is not None:
                        disp = imm
                    else:
                        idx_reg = _norm_thumb_reg(inner[1].split()[0])
                        disp = None
                reg_ops = [_norm_thumb_reg(x) for x in ops_list[:i]]
                return reg_ops, base, idx_reg, disp
        return None

    changed = True
    rounds = 0
    while changed:
        changed = False
        rounds += 1
        if rounds > 24:
            raise RuntimeError(f"[{target_triple}] taint fixed-point failed to converge")

        for idx, ins in enumerate(insns):
            cur_flags = in_flags[idx]
            if cur_flags is None:
                continue
            regs = dict(in_regs[idx])
            stack = dict(in_stack[idx])
            flags_taint, flags_is_rho32 = cur_flags
            mn = ins.mnemonic
            base_mn = mn[:-2] if mn.endswith(".w") else mn
            ops = _split_top_operands(ins.operands)

            def _rt(r: str | None) -> str:
                if r is None:
                    return TAINT_PUBLIC
                return regs.get(r, TAINT_PUBLIC)

            if base_mn in ("push", "pop", "bx"):
                pass
            elif base_mn == "it":
                if flags_taint == TAINT_SECRET or not flags_is_rho32:
                    raise RuntimeError(
                        f"[{target_triple}] Thumb-2 `it ne` at 0x{ins.addr:x} not predicated on public `tst <rho>, #0x20` "
                        f"(flags_taint={flags_taint}, is_rho32={flags_is_rho32})"
                    )
            elif base_mn == "movne" and len(ops) == 2:
                dst = _norm_thumb_reg(ops[0])
                src_t = _rt(_norm_thumb_reg(ops[1]))
                regs[dst] = _join_taint(_rt(dst), src_t)
            elif base_mn in ("movw", "movt") and len(ops) == 2:
                dst = _norm_thumb_reg(ops[0])
                if ins.relocs:
                    regs[dst] = TAINT_RODATA_PTR
                elif base_mn == "movw":
                    regs[dst] = TAINT_PUBLIC
            elif base_mn in ("mov", "movs", "mvn", "mvns") and len(ops) == 2:
                dst = _norm_thumb_reg(ops[0])
                val = TAINT_PUBLIC if _parse_int_literal(ops[1]) is not None else _rt(_norm_thumb_reg(ops[1]))
                regs[dst] = val
                if base_mn.endswith("s"):
                    flags_taint, flags_is_rho32 = val, False
            elif base_mn in ("ldr", "ldrd"):
                mem = _parse_thumb_mem(ops)
                if mem is not None:
                    dst_regs, base, idx_reg, disp = mem
                    bt, it = _rt(base), _rt(idx_reg)
                    if TAINT_SECRET in (bt, it):
                        raise RuntimeError(
                            f"[{target_triple}] SECRET-indexed memory load at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    if idx_reg is not None:
                        entry = f"0x{ins.addr:x}: {mn} {ins.operands}"
                        if entry not in indexed_mem_ops:
                            indexed_mem_ops.append(entry)
                    for off_i, dr in enumerate(dst_regs):
                        if base == "sp" and disp is not None:
                            val = stack.get(disp + off_i * 4, TAINT_PUBLIC)
                        elif bt == TAINT_RODATA_PTR:
                            val = TAINT_PUBLIC
                        else:
                            val = TAINT_SECRET
                        regs[dr] = val
            elif base_mn == "ldm" and len(ops) >= 2:
                base = _norm_thumb_reg(ops[0])
                bt = _rt(base)
                if bt == TAINT_SECRET:
                    raise RuntimeError(
                        f"[{target_triple}] SECRET-indexed ldm at 0x{ins.addr:x}: {ins.raw_line}"
                    )
                reg_list = [
                    _norm_thumb_reg(r)
                    for r in ins.operands.split("{", 1)[1].split("}", 1)[0].split(",")
                ]
                for dr in reg_list:
                    regs[dr] = TAINT_PUBLIC if bt == TAINT_RODATA_PTR else TAINT_SECRET
            elif base_mn in ("str", "strd"):
                mem = _parse_thumb_mem(ops)
                if mem is not None:
                    src_regs, base, idx_reg, disp = mem
                    if TAINT_SECRET in (_rt(base), _rt(idx_reg)):
                        raise RuntimeError(
                            f"[{target_triple}] SECRET-indexed memory store at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    if idx_reg is not None:
                        entry = f"0x{ins.addr:x}: {mn} {ins.operands}"
                        if entry not in indexed_mem_ops:
                            indexed_mem_ops.append(entry)
                    if base == "sp" and disp is not None:
                        for off_i, sr in enumerate(src_regs):
                            stack[disp + off_i * 4] = _rt(sr)
            elif base_mn in ("cmp", "cmn", "tst") and len(ops) == 2:
                t0 = _rt(_norm_thumb_reg(ops[0]))
                imm = _parse_int_literal(ops[1])
                t1 = TAINT_PUBLIC if imm is not None else _rt(_norm_thumb_reg(ops[1].split()[0]))
                flags_taint = _join_taint(t0, t1)
                if flags_taint == TAINT_SECRET:
                    raise RuntimeError(
                        f"[{target_triple}] SECRET-dependent comparison/test at 0x{ins.addr:x}: {ins.raw_line}"
                    )
                flags_is_rho32 = base_mn == "tst" and imm == 0x20 and flags_taint != TAINT_SECRET
            elif base_mn in ("lsl", "lsls", "lsr", "lsrs", "asr", "asrs", "ror", "rors"):
                dst = _norm_thumb_reg(ops[0])
                s1 = _rt(_norm_thumb_reg(ops[1])) if len(ops) >= 3 else _rt(dst)
                cnt_op = ops[2] if len(ops) >= 3 else ops[1]
                if _parse_int_literal(cnt_op) is None:
                    cnt_t = _rt(_norm_thumb_reg(cnt_op))
                    if cnt_t == TAINT_SECRET:
                        raise RuntimeError(
                            f"[{target_triple}] SECRET shift/rotate count at 0x{ins.addr:x}: {ins.raw_line}"
                        )
                    s1 = _join_taint(s1, cnt_t)
                val = TAINT_SECRET if s1 == TAINT_SECRET else TAINT_PUBLIC
                regs[dst] = val
                if base_mn.endswith("s"):
                    flags_taint, flags_is_rho32 = val, False
            elif base_mn in ("add", "adds", "sub", "subs", "eor", "eors", "bic", "bics", "orr", "orrs", "and", "ands", "orn", "orns") and len(ops) >= 2:
                dst = _norm_thumb_reg(ops[0])
                if len(ops) == 2:
                    s1 = _rt(dst)
                    s2 = TAINT_PUBLIC if _parse_int_literal(ops[1]) is not None else _rt(_norm_thumb_reg(ops[1].split()[0]))
                else:
                    s1 = _rt(_norm_thumb_reg(ops[1]))
                    s2 = TAINT_PUBLIC if _parse_int_literal(ops[2]) is not None else _rt(_norm_thumb_reg(ops[2].split()[0]))
                if dst == "sp":
                    regs[dst] = TAINT_STACK_PTR
                else:
                    merged = _join_taint(s1, s2)
                    if base_mn in ("add", "adds", "sub", "subs") and TAINT_SECRET not in (s1, s2):
                        if TAINT_RODATA_PTR in (s1, s2):
                            merged = TAINT_RODATA_PTR
                        elif TAINT_STATE_PTR in (s1, s2):
                            merged = TAINT_STATE_PTR
                    regs[dst] = merged
                    if base_mn.endswith("s"):
                        flags_taint, flags_is_rho32 = merged, False
            elif base_mn == "bne":
                if flags_taint == TAINT_SECRET:
                    raise RuntimeError(
                        f"[{target_triple}] SECRET-dependent conditional branch at 0x{ins.addr:x}: {ins.raw_line}"
                    )
                tgt = _parse_branch_target_addr(ins.operands)
                if tgt is None or tgt not in addr_to_idx:
                    raise RuntimeError(f"invalid loop target: {ins.raw_line}")
                for s_idx in [addr_to_idx[tgt]] + ([idx + 1] if idx + 1 < len(insns) else []):
                    for rk, rv in regs.items():
                        prev = in_regs[s_idx].get(rk)
                        joined = rv if prev is None else _join_taint(prev, rv)
                        if joined != prev:
                            in_regs[s_idx][rk] = joined
                            changed = True
                    for sk, sv in stack.items():
                        prev_s = in_stack[s_idx].get(sk)
                        joined_s = sv if prev_s is None else _join_taint(prev_s, sv)
                        if joined_s != prev_s:
                            in_stack[s_idx][sk] = joined_s
                            changed = True
                    prev_f = in_flags[s_idx]
                    joined_f = (
                        (flags_taint, flags_is_rho32)
                        if prev_f is None
                        else (_join_taint(prev_f[0], flags_taint), prev_f[1] and flags_is_rho32)
                    )
                    if joined_f != prev_f:
                        in_flags[s_idx] = joined_f
                        changed = True
                continue
            else:
                raise RuntimeError(f"[{target_triple}] unsupported instruction: {ins.raw_line}")

            if idx + 1 < len(insns) and not (
                base_mn == "bx" or (base_mn == "pop" and "pc" in ins.operands.lower())
            ):
                s_idx = idx + 1
                for rk, rv in regs.items():
                    prev = in_regs[s_idx].get(rk)
                    joined = rv if prev is None else _join_taint(prev, rv)
                    if joined != prev:
                        in_regs[s_idx][rk] = joined
                        changed = True
                for sk, sv in stack.items():
                    prev_s = in_stack[s_idx].get(sk)
                    joined_s = sv if prev_s is None else _join_taint(prev_s, sv)
                    if joined_s != prev_s:
                        in_stack[s_idx][sk] = joined_s
                        changed = True
                prev_f = in_flags[s_idx]
                joined_f = (
                    (flags_taint, flags_is_rho32)
                    if prev_f is None
                    else (_join_taint(prev_f[0], flags_taint), prev_f[1] and flags_is_rho32)
                )
                if joined_f != prev_f:
                    in_flags[s_idx] = joined_f
                    changed = True

    return {
        "target": target_triple,
        "arch": "thumb",
        "instruction_count": len(insns),
        "loop_backedges": loop_backedges,
        "thumb_public_rho_it_moves": thumb_it_moves,
        "indexed_mem_ops": indexed_mem_ops,
    }


def audit_disassembly_text(disasm_text: str, target_triple: str) -> dict[str, object]:
    insns = parse_objdump_disassembly(disasm_text)
    if len(insns) < 32:
        raise RuntimeError(
            f"[{target_triple}] suspiciously short keccak_f1600 disassembly ({len(insns)} instructions)"
        )
    arch = _detect_arch(target_triple)
    if arch == "x86_64":
        return _audit_x86_64(insns, target_triple)
    if arch == "aarch64":
        return _audit_aarch64(insns, target_triple)
    return _audit_thumb(insns, target_triple)


def _expect_raises(fn, substr: str) -> None:
    try:
        fn()
    except RuntimeError as exc:
        if substr not in str(exc):
            raise RuntimeError(f"expected error containing {substr!r}, got: {exc}") from exc
        return
    raise RuntimeError(f"expected RuntimeError containing {substr!r}, but call succeeded")


def run_self_tests() -> None:
    def _pad_x86(body: list[str]) -> str:
        lines = ["0000000000000000 <_RNvCs_14clathrate_core12keccak_f1600>:"]
        lines.append("       0: 31 c9\txorl\t%ecx, %ecx")
        lines.append("       2: 48 8d 15 00 00 00 00\tleaq\t(%rip), %rdx")
        lines.append("\t\t0000000000000005:  R_X86_64_PC32\t.rodata")
        addr = 0x10
        for b in body:
            lines.append(f"      {addr:x}: 90\t{b}")
            addr += 4
        while len(lines) < 40:
            lines.append(f"      {addr:x}: 48 31 c0\txorq\t$0x1, %r8")
            addr += 4
        lines.append(f"      {addr:x}: 48 83 c1 08\taddq\t$0x8, %rcx")
        addr += 4
        lines.append(f"      {addr:x}: 48 81 f9 c0 00 00 00\tcmpq\t$0xc0, %rcx")
        addr += 7
        lines.append(f"      {addr:x}: 75 00\tjne\t0x10")
        addr += 2
        lines.append(f"      {addr:x}: c3\tretq")
        return "\n".join(lines)

    # 1. Positive x86_64 fixture passes
    ok_x86 = _pad_x86(["movq\t(%rdi), %rax", "xorq\t(%rcx,%rdx), %rax", "rolq\t$0x1, %rax", "movq\t%rax, (%rdi)"])
    res_x86 = audit_disassembly_text(ok_x86, "x86_64-unknown-linux-gnu")
    if res_x86["loop_backedges"] != [f"0x{parse_objdump_disassembly(ok_x86)[-2].addr:x}->0x10"]:
        raise RuntimeError("incorrect x86 loop target")

    # 2. Negative x86_64: forward conditional branch (`je`) rejected
    _expect_raises(
        lambda: audit_disassembly_text(_pad_x86(["je\t0x90"]), "x86_64-unknown-linux-gnu"),
        "unexpected branch instruction",
    )

    # 3. Negative x86_64: `cmovne` rejected
    _expect_raises(
        lambda: audit_disassembly_text(_pad_x86(["cmovneq\t%rax, %rbx"]), "x86_64-unknown-linux-gnu"),
        "forbidden conditional/call instruction",
    )

    # 4. Negative x86_64: secret-indexed S-box table lookup rejected
    _expect_raises(
        lambda: audit_disassembly_text(
            _pad_x86(["movq\t(%rdi), %rax", "movq\t(%rdx,%rax,8), %rbx"]),
            "x86_64-unknown-linux-gnu",
        ),
        "SECRET-indexed memory address",
    )

    # 5. Negative x86_64: secret-dependent loop comparison rejected
    _expect_raises(
        lambda: audit_disassembly_text(
            _pad_x86(["movq\t(%rdi), %rax", "cmpq\t$0x0, %rax"]),
            "x86_64-unknown-linux-gnu",
        ),
        "SECRET-dependent comparison/test",
    )

    def _pad_aarch64(body: list[str]) -> str:
        lines = ["0000000000000000 <_RNvCs_14clathrate_core12keccak_f1600>:"]
        lines.append("       0: d2800015\tmov\tx21, #0x0")
        lines.append("       4: 90000009\tadrp\tx9, 0x0")
        lines.append("       8: 91000129\tadd\tx9, x9, #0x0")
        addr = 0x10
        for b in body:
            lines.append(f"      {addr:x}: d503201f\t{b}")
            addr += 4
        while len(lines) < 40:
            lines.append(f"      {addr:x}: d280002a\tmov\tx10, #0x1")
            addr += 4
        lines.append(f"      {addr:x}: 910022b5\tadd\tx21, x21, #0x8")
        addr += 4
        lines.append(f"      {addr:x}: f10302bf\tcmp\tx21, #0xc0")
        addr += 4
        lines.append(f"      {addr:x}: 54ffff01\tb.ne\t0x10")
        addr += 4
        lines.append(f"      {addr:x}: d65f03c0\tret")
        return "\n".join(lines)

    # 6. Positive aarch64 fixture passes
    ok_a64 = _pad_aarch64(["ldr\tx1, [x0, #0x8]", "ldr\tx2, [x9, x21]", "eor\tx1, x1, x2", "str\tx1, [x0, #0x8]"])
    audit_disassembly_text(ok_a64, "aarch64-unknown-linux-gnu")

    # 7. Negative aarch64: `b.hi` bounds-check forward branch rejected
    _expect_raises(
        lambda: audit_disassembly_text(_pad_aarch64(["b.hi\t0x90"]), "aarch64-unknown-linux-gnu"),
        "unexpected conditional branch",
    )

    # 8. Negative aarch64: `csel` rejected
    _expect_raises(
        lambda: audit_disassembly_text(_pad_aarch64(["csel\tx1, x2, x3, eq"]), "aarch64-unknown-linux-gnu"),
        "forbidden branch/select/call instruction",
    )

    # 9. Negative aarch64: secret-indexed load `[x0, x1]` where `x1` holds lane secret rejected
    _expect_raises(
        lambda: audit_disassembly_text(
            _pad_aarch64(["ldr\tx1, [x0]", "ldr\tx2, [x0, x1]"]),
            "aarch64-unknown-linux-gnu",
        ),
        "SECRET-indexed memory load",
    )

    def _pad_thumb(body: list[str]) -> str:
        lines = ["00000000 <_RNvCs_14clathrate_core12keccak_f1600>:"]
        lines.append("       0: 2400\tmovs\tr4, #0x0")
        lines.append("       2: f240 0600\tmovw\tr6, #0x0")
        lines.append("\t\t00000002:  R_ARM_THM_MOVW_ABS_NC\t.rodata")
        lines.append("       6: f2c0 0600\tmovt\tr6, #0x0")
        lines.append("\t\t00000006:  R_ARM_THM_MOVT_ABS\t.rodata")
        addr = 0x10
        for b in body:
            lines.append(f"      {addr:x}: bf00\t{b}")
            addr += 4
        while len(lines) < 42:
            lines.append(f"      {addr:x}: 2501\tmovs\tr5, #0x1")
            addr += 4
        lines.append(f"      {addr:x}: 3408\tadds\tr4, #0x8")
        addr += 4
        lines.append(f"      {addr:x}: 2cc0\tcmp\tr4, #0xc0")
        addr += 4
        lines.append(f"      {addr:x}: f47f aff0\tbne.w\t0x10")
        addr += 4
        lines.append(f"      {addr:x}: bd10\tpop\t{{r4, pc}}")
        return "\n".join(lines)

    # 10. Positive thumbv7em fixture with public RHO[t] `tst #0x20` + `it ne; movne` passes
    ok_thumb = _pad_thumb(
        [
            "ldr\tr1, [r6, r4]",
            "tst.w\tr1, #0x20",
            "it\tne",
            "movne\tr2, r3",
        ]
    )
    res_th = audit_disassembly_text(ok_thumb, "thumbv7em-none-eabihf")
    if res_th["thumb_public_rho_it_moves"] != 1:
        raise RuntimeError("incorrect Thumb IT count")

    # 11. Negative thumbv7em: `it ne` predicated on non-#0x20 comparison rejected
    _expect_raises(
        lambda: audit_disassembly_text(
            _pad_thumb(["cmp\tr4, #0x4", "it\tne", "movne\tr2, r3"]),
            "thumbv7em-none-eabihf",
        ),
        "not predicated on public `tst <rho>, #0x20`",
    )

    # 12. Negative thumbv7em: secret shift count rejected
    _expect_raises(
        lambda: audit_disassembly_text(
            _pad_thumb(["ldr\tr1, [r0, #0x0]", "lsl.w\tr2, r3, r1"]),
            "thumbv7em-none-eabihf",
        ),
        "SECRET shift/rotate count",
    )

    # 13. Negative thumbv7em: table branch `tbb` rejected
    _expect_raises(
        lambda: audit_disassembly_text(
            _pad_thumb(["tbb\t[pc, r1]"]),
            "thumbv7em-none-eabihf",
        ),
        "forbidden branch/table/call instruction",
    )

    _expect_raises(
        lambda: audit_disassembly_text(_pad_x86(["jne\t0x2"]), DEFAULT_TARGETS[0]),
        "expected one round loop",
    )
    _expect_raises(
        lambda: parse_objdump_disassembly(ok_x86.replace("\tjne\t", "  jne  ")),
        "unparsed disassembly",
    )
    _expect_raises(
        lambda: audit_disassembly_text(_pad_thumb(["<unknown>"]), DEFAULT_TARGETS[2]),
        "unsupported instruction",
    )
    print("keccak_asm_audit self-test passed: 16 positive/negative x86_64, aarch64 & thumbv7em regressions OK")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="path to workspace root (default: parent of tools/)",
    )
    parser.add_argument(
        "--targets",
        nargs="+",
        default=list(DEFAULT_TARGETS),
        help="target triples to build and audit (default: %(default)s)",
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=None,
        help="Cargo target directory for emitted objects (default: <repo>/target/keccak-asm-audit)",
    )
    parser.add_argument(
        "--objdump",
        default=None,
        help="explicit path to llvm-objdump",
    )
    parser.add_argument(
        "--allow-build-std",
        action="store_true",
        help="fall back to `-Zbuild-std=core` (`RUSTC_BOOTSTRAP=1`) when a target's prebuilt `core` is absent",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="optional path to write structured JSON audit summary",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run offline positive/negative disassembly audit regressions",
    )
    args = parser.parse_args()

    if args.self_test:
        run_self_tests()
        return

    repo_root = args.repo_root.resolve()
    target_dir = (
        args.target_dir.resolve()
        if args.target_dir is not None
        else (repo_root / "target" / "keccak-asm-audit")
    )
    objdump_bin = find_llvm_objdump(args.objdump)

    rustc_bin = shutil.which("rustc") or "rustc"
    rustc_vv = subprocess.check_output([rustc_bin, "-vV"], text=True).strip()
    llvm_line = next(
        (ln.split(":", 1)[1].strip() for ln in rustc_vv.splitlines() if ln.startswith("LLVM version:")),
        "unknown",
    )
    rustc_line = rustc_vv.splitlines()[0]

    results: list[dict[str, object]] = []
    for triple in args.targets:
        obj_path = build_core_release_object(
            repo_root, triple, target_dir, allow_build_std=args.allow_build_std
        )
        sym = find_keccak_symbol(objdump_bin, obj_path)
        disasm = disassemble_symbol(objdump_bin, obj_path, sym)
        summary = audit_disassembly_text(disasm, triple)
        summary["symbol"] = sym
        summary["object"] = obj_path.name
        results.append(summary)
        note = ""
        if summary["thumb_public_rho_it_moves"]:
            note = (
                f", thumb_public_rho_it_moves={summary['thumb_public_rho_it_moves']} "
                "(public RHO[t] & 0x20 half-swap predication; see SIDE-01 scope limits)"
            )
        print(
            f"[PASS] {triple}: symbol={sym}, insns={summary['instruction_count']}, "
            f"loop_backedges={len(summary['loop_backedges'])}, "
            f"public_indexed_mem_ops={len(summary['indexed_mem_ops'])}{note}"
        )

    report = {
        "rustc": rustc_line,
        "llvm_version": llvm_line,
        "objdump": Path(objdump_bin).name,
        "scope_notice": (
            "Applies only to the inspected rustc/LLVM version, release profile, and target triples; "
            "does not establish silicon microarchitectural, power, or EM side-channel resistance."
        ),
        "targets": results,
    }
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n")

    print(
        f"Verified keccak_f1600 release disassembly across {len(results)} target(s) "
        f"({rustc_line}, LLVM {llvm_line}) OK"
    )


if __name__ == "__main__":
    main()
