# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Automated Linux QEMU `-device vmgenid` live VM snapshot-restore harness (`#6` / `RB-03` / `VAULT-02`).

Capabilities:
  1. Live Hypervisor Execution (`python3 -BOO tools/qemu_vmgenid_runner.py --run` on Linux x86_64):
     - Builds `clathrate-sys` integration probe `vmgenid_snapshot_probe` (zero new crates in `Cargo.lock`).
     - Compiles a minimal guest `/dev/vmgenid` ACPI `miscdevice` kernel module (`clathrate_vmgenid_dev.ko`)
       against `/lib/modules/<kver>/build` that maps QEMU's `-device vmgenid` ACPI `ADDR` physical
       memory (`VGIA + 0x28`) into a shared read-only `mmap` page at `/dev/vmgenid`, synchronized via
       both `register_random_vmfork_notifier` and a 1-jiffy hardware-RAM poll.
     - Packs an uncompressed SVR4 `newc` (`070701`) `initramfs` containing `/init`, the kernel module,
       `vmgenid_snapshot_probe`, and required host shared libraries (`ldd`).
     - Boots `qemu-system-x86_64` (`-machine q35,accel=kvm:tcg -device vmgenid,guid=<GUID_0>`), asserts
       `/dev/vmgenid` is present and matches `<GUID_0>` (`16` non-zero little-endian bytes), warms
       `ClathrateRbg256`, `ClathrateRbg512`, and `global_fill`, and snapshots live VM RAM/state via QMP
       `stop` + `migrate`.
     - Restores four independent VMs from the identical saved VM snapshot (`-incoming defer`):
       * `neg_control_1` & `neg_control_2` (`guid = GUID_0` unchanged): proves identical PID,
         unchanged `OsPlatform::execution_context_token()`, `reseed_count == 1` (no reseed), and
         byte-for-byte identical outputs across `ClathrateRbg256`, `ClathrateRbg512`, and
         `global_fill_with_alpha` (demonstrating non-trivial clone state reproduction prior to rotation).
       * `sibling_a` (`guid = GUID_A`) & `sibling_b` (`guid = GUID_B`): proves unchanged PID,
         `OsPlatform::execution_context_token()` rotation on the first sample after settling,
         automatic `VaultedDrbg` re-instantiation (`reseed_count`: `1 -> 2`), and full stream divergence
         across `ClathrateRbg256`, `ClathrateRbg512`, `global_fill_with_alpha`, and `global_fill`.
  2. Offline Determinism & Verifier Regression Suite (`--self-test`, all OSes):
     - Runs positive and negative regressions covering QEMU little-endian GUID encoding, SVR4 `newc`
       `cpio` archive packing, `ldd` shared-library parsing, and fail-closed rejection of PID changes,
       stale tokens, missing reseeds, non-identical negative controls, or colliding sibling streams.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


GUID_INITIAL = "11111111-2222-3333-4444-555555555555"
GUID_SIBLING_A = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
GUID_SIBLING_B = "99999999-8888-4777-9666-121212121212"

PRE_MARKER = "CLATHRATE_VMGENID_PRE_SNAPSHOT "
POST_MARKER = "CLATHRATE_VMGENID_POST_RESTORE "
EXIT_MARKER = "CLATHRATE_GUEST_INIT_EXIT "

GUEST_KERNEL_MODULE_C = r"""// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal QEMU `-device vmgenid` -> `/dev/vmgenid` guest character device for
 * Clathrate live VM snapshot-restore verification (`#6` / `VAULT-02`).
 *
 * Mainline Linux `drivers/virt/vmgenid.c` consumes the ACPI `VM_Gen_Counter` /
 * `QEMUVGID` `ADDR` physical region internally (`add_vmfork_randomness`) without
 * registering `/dev/vmgenid`. This test module maps that same 16-byte ACPI buffer
 * read-only into a page-aligned kernel page exposed at `/dev/vmgenid` (`read` + `mmap`).
 */

#include <linux/acpi.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/notifier.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/timer.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#define VMGENID_BYTES 16

static void *vmgenid_hw_virt;
static struct page *vmgenid_shared_page;
static u8 *vmgenid_shared_kva;
static DEFINE_SPINLOCK(vmgenid_sync_lock);
static struct timer_list vmgenid_poll_timer;
static bool vmfork_nb_registered;

static void vmgenid_sync_locked(bool mix_entropy)
{
    unsigned long flags;

    spin_lock_irqsave(&vmgenid_sync_lock, flags);
    if (vmgenid_hw_virt && vmgenid_shared_kva) {
        if (memcmp(vmgenid_shared_kva, vmgenid_hw_virt, VMGENID_BYTES) != 0) {
            memcpy(vmgenid_shared_kva, vmgenid_hw_virt, VMGENID_BYTES);
            smp_wmb();
            if (mix_entropy)
                add_device_randomness(vmgenid_shared_kva, VMGENID_BYTES);
        }
    }
    spin_unlock_irqrestore(&vmgenid_sync_lock, flags);
}

#if IS_ENABLED(CONFIG_VMGENID)
static int vmgenid_vmfork_event(struct notifier_block *nb, unsigned long action, void *data)
{
    (void)nb;
    (void)action;
    (void)data;
    vmgenid_sync_locked(false);
    return NOTIFY_OK;
}

static struct notifier_block vmgenid_vmfork_nb = {
    .notifier_call = vmgenid_vmfork_event,
};
#endif

static void vmgenid_poll_cb(struct timer_list *t)
{
    (void)t;
    vmgenid_sync_locked(!IS_ENABLED(CONFIG_VMGENID));
    mod_timer(&vmgenid_poll_timer, jiffies + 1);
}

static ssize_t vmgenid_dev_read(struct file *filp, char __user *buf, size_t count, loff_t *ppos)
{
    u8 snap[VMGENID_BYTES];
    unsigned long flags;

    (void)filp;
    if (*ppos >= VMGENID_BYTES)
        return 0;
    if (count > VMGENID_BYTES - (size_t)*ppos)
        count = VMGENID_BYTES - (size_t)*ppos;

    vmgenid_sync_locked(false);
    spin_lock_irqsave(&vmgenid_sync_lock, flags);
    memcpy(snap, vmgenid_shared_kva, VMGENID_BYTES);
    spin_unlock_irqrestore(&vmgenid_sync_lock, flags);

    if (copy_to_user(buf, snap + *ppos, count))
        return -EFAULT;
    *ppos += count;
    return (ssize_t)count;
}

static int vmgenid_dev_mmap(struct file *filp, struct vm_area_struct *vma)
{
    unsigned long size = vma->vm_end - vma->vm_start;

    (void)filp;
    if (vma->vm_pgoff != 0 || size == 0 || size > PAGE_SIZE)
        return -EINVAL;
    if (vma->vm_flags & VM_WRITE)
        return -EPERM;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    vm_flags_clear(vma, VM_MAYWRITE);
#else
    vma->vm_flags &= ~VM_MAYWRITE;
#endif

    return remap_pfn_range(
        vma,
        vma->vm_start,
        page_to_pfn(vmgenid_shared_page),
        size,
        vma->vm_page_prot
    );
}

static const struct file_operations vmgenid_dev_fops = {
    .owner = THIS_MODULE,
    .read = vmgenid_dev_read,
    .mmap = vmgenid_dev_mmap,
    .llseek = default_llseek,
};

static struct miscdevice vmgenid_miscdev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "vmgenid",
    .fops = &vmgenid_dev_fops,
    .mode = 0444,
};

static int vmgenid_eval_addr_handle(acpi_handle handle, phys_addr_t *out_phys)
{
    struct acpi_buffer parsed = { ACPI_ALLOCATE_BUFFER, NULL };
    union acpi_object *obj;
    acpi_status st;
    int ret = 0;

    st = acpi_evaluate_object(handle, "ADDR", NULL, &parsed);
    if (ACPI_FAILURE(st))
        return -ENODEV;

    obj = parsed.pointer;
    if (!obj || obj->type != ACPI_TYPE_PACKAGE || obj->package.count != 2 ||
        obj->package.elements[0].type != ACPI_TYPE_INTEGER ||
        obj->package.elements[1].type != ACPI_TYPE_INTEGER) {
        ret = -EINVAL;
        goto out;
    }

    *out_phys = ((phys_addr_t)obj->package.elements[0].integer.value) |
                (((phys_addr_t)obj->package.elements[1].integer.value) << 32);
    if (*out_phys == 0)
        ret = -ENODEV;

out:
    kfree(parsed.pointer);
    return ret;
}

static int vmgenid_find_acpi_phys(phys_addr_t *out_phys)
{
    static const char * const hids[] = { "QEMUVGID", "VM_Gen_Counter", "VMGENCTR" };
    acpi_handle sb_vgen = NULL;
    size_t i;

    if (ACPI_SUCCESS(acpi_get_handle(NULL, "\\_SB.VGEN", &sb_vgen)) && sb_vgen) {
        if (vmgenid_eval_addr_handle(sb_vgen, out_phys) == 0)
            return 0;
    }

    for (i = 0; i < ARRAY_SIZE(hids); i++) {
        struct acpi_device *adev = acpi_dev_get_first_match_dev(hids[i], NULL, -1);
        if (adev) {
            int rc = vmgenid_eval_addr_handle(acpi_device_handle(adev), out_phys);
            acpi_dev_put(adev);
            if (rc == 0)
                return 0;
        }
    }
    return -ENODEV;
}

static int __init clathrate_vmgenid_init(void)
{
    phys_addr_t phys = 0;
    int ret;

    ret = vmgenid_find_acpi_phys(&phys);
    if (ret)
        return ret;

    vmgenid_shared_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!vmgenid_shared_page)
        return -ENOMEM;
    SetPageReserved(vmgenid_shared_page);
    vmgenid_shared_kva = page_address(vmgenid_shared_page);

    vmgenid_hw_virt = memremap(phys, VMGENID_BYTES, MEMREMAP_WB);
    if (!vmgenid_hw_virt) {
        ret = -ENOMEM;
        goto err_page;
    }

    memcpy(vmgenid_shared_kva, vmgenid_hw_virt, VMGENID_BYTES);
    smp_wmb();

    ret = misc_register(&vmgenid_miscdev);
    if (ret)
        goto err_unmap;

#if IS_ENABLED(CONFIG_VMGENID)
    if (register_random_vmfork_notifier(&vmgenid_vmfork_nb) == 0)
        vmfork_nb_registered = true;
#endif

    timer_setup(&vmgenid_poll_timer, vmgenid_poll_cb, 0);
    mod_timer(&vmgenid_poll_timer, jiffies + 1);
    return 0;

err_unmap:
    memunmap(vmgenid_hw_virt);
    vmgenid_hw_virt = NULL;
err_page:
    ClearPageReserved(vmgenid_shared_page);
    __free_page(vmgenid_shared_page);
    vmgenid_shared_page = NULL;
    vmgenid_shared_kva = NULL;
    return ret;
}

static void __exit clathrate_vmgenid_exit(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
    timer_delete_sync(&vmgenid_poll_timer);
#else
    del_timer_sync(&vmgenid_poll_timer);
#endif
#if IS_ENABLED(CONFIG_VMGENID)
    if (vmfork_nb_registered)
        unregister_random_vmfork_notifier(&vmgenid_vmfork_nb);
#endif
    misc_deregister(&vmgenid_miscdev);
    if (vmgenid_hw_virt)
        memunmap(vmgenid_hw_virt);
    if (vmgenid_shared_page) {
        ClearPageReserved(vmgenid_shared_page);
        __free_page(vmgenid_shared_page);
    }
}

module_init(clathrate_vmgenid_init);
module_exit(clathrate_vmgenid_exit);
MODULE_DESCRIPTION("Clathrate QEMU vmgenid /dev/vmgenid test bridge");
MODULE_LICENSE("GPL");
"""

GUEST_INIT_C = r"""/* SPDX-FileCopyrightText: 2026 mutedloop */
/* SPDX-License-Identifier: Apache-2.0 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static void configure_serial_console(void) {
    const char *devs[] = { "/dev/ttyS0", "/dev/ttyAMA0", "/dev/console" };
    int fd = -1;
    for (size_t i = 0; i < sizeof(devs) / sizeof(devs[0]); i++) {
        fd = open(devs[i], O_RDWR | O_NOCTTY);
        if (fd >= 0) {
            break;
        }
    }
    if (fd >= 0) {
        struct termios tio;
        if (tcgetattr(fd, &tio) == 0) {
            tio.c_lflag &= (tcflag_t)~(ECHO | ECHOE | ECHOK | ECHONL);
            tio.c_iflag |= ICRNL;
            tio.c_oflag &= (tcflag_t)~OPOST;
            (void)tcsetattr(fd, TCSANOW, &tio);
        }
        (void)dup2(fd, STDIN_FILENO);
        (void)dup2(fd, STDOUT_FILENO);
        (void)dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO) {
            close(fd);
        }
    }
}

static int load_vmgenid_module(const char *ko_path) {
    int fd = open(ko_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "init: open(%s) failed: %s\n", ko_path, strerror(errno));
        return -1;
    }
    long rc = syscall(SYS_finit_module, fd, "", 0);
    int saved = errno;
    close(fd);
    if (rc != 0) {
        fprintf(stderr, "init: finit_module(%s) failed: %s\n", ko_path, strerror(saved));
        return -1;
    }
    return 0;
}

int main(void) {
    (void)mkdir("/proc", 0755);
    (void)mkdir("/sys", 0755);
    (void)mkdir("/dev", 0755);
    (void)mount("proc", "/proc", "proc", 0, NULL);
    (void)mount("sysfs", "/sys", "sysfs", 0, NULL);
    (void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);

    configure_serial_console();
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    if (load_vmgenid_module("/lib/modules/clathrate_vmgenid_dev.ko") != 0) {
        printf("CLATHRATE_GUEST_INIT_EXIT rc=91\n");
        sync();
        reboot(RB_POWER_OFF);
        return 91;
    }

    for (int i = 0; i < 100; i++) {
        if (access("/dev/vmgenid", R_OK) == 0) {
            break;
        }
        struct timespec req = { .tv_sec = 0, .tv_nsec = 10 * 1000 * 1000 };
        nanosleep(&req, NULL);
    }
    if (access("/dev/vmgenid", R_OK) != 0) {
        fprintf(stderr, "init: /dev/vmgenid did not appear after module load\n");
        printf("CLATHRATE_GUEST_INIT_EXIT rc=92\n");
        sync();
        reboot(RB_POWER_OFF);
        return 92;
    }

    pid_t child = fork();
    if (child == 0) {
        char *const argv[] = {
            "/bin/vmgenid_snapshot_probe",
            "--exact",
            "vmgenid_guest_probe_entry",
            "--nocapture",
            "--test-threads=1",
            NULL,
        };
        char *const envp[] = {
            "CLATHRATE_VMGENID_GUEST_PROBE=1",
            "RUST_BACKTRACE=1",
            "PATH=/bin",
            NULL,
        };
        execve("/bin/vmgenid_snapshot_probe", argv, envp);
        perror("init: execve(/bin/vmgenid_snapshot_probe)");
        _exit(127);
    }

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            break;
        }
    }
    int exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : (128 + WTERMSIG(status));
    printf("CLATHRATE_GUEST_INIT_EXIT rc=%d\n", exit_code);
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    return exit_code;
}
"""


def extract_marker_payload(line: str, marker: str) -> str | None:
    """Extract trailing payload after `marker` even when `libtest` prefixes `test ... ... ` on the same line."""
    idx = line.find(marker)
    if idx < 0:
        return None
    return line[idx + len(marker) :].strip()


def uuid_to_qemu_le_hex(guid_str: str) -> str:
    """Convert an RFC 4122 UUID string to QEMU's 16-byte little-endian `vmgenid` wire hex."""
    return uuid.UUID(guid_str).bytes_le.hex()


def parse_ldd_library_paths(ldd_stdout: str) -> list[tuple[str, Path]]:
    """Extract `(guest_abs_path, host_real_path)` pairs from `ldd` output on an ELF binary."""
    entries: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for raw_line in ldd_stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("linux-vdso.so") or "statically linked" in line:
            continue
        if "=>" in line:
            lhs, rhs = line.split("=>", 1)
            lhs = lhs.strip()
            rhs = rhs.strip()
            if rhs.startswith("not found"):
                raise RuntimeError(f"missing shared library in ldd output: {raw_line!r}")
            m = re.match(r"^(/\S+)\s+\(0x[0-9a-fA-F]+\)$", rhs)
            if m:
                rhs_path = m.group(1)
                real_target = Path(rhs_path).resolve()
                # On usrmerge glibc (`2.35+`), `ldd` prints `/lib64/ld-linux-... => /usr/lib64/ld-linux-...`;
                # stage at BOTH `lhs` (needed by ELF `PT_INTERP`) and `rhs`.
                for cand in ([lhs, rhs_path] if lhs.startswith("/") else [rhs_path]):
                    if cand not in seen:
                        seen.add(cand)
                        entries.append((cand, real_target))
            continue
        m_direct = re.match(r"^(/\S+)\s+\(0x[0-9a-fA-F]+\)$", line)
        if m_direct:
            guest_path = m_direct.group(1)
            if guest_path not in seen:
                seen.add(guest_path)
                entries.append((guest_path, Path(guest_path).resolve()))
    return entries


def build_newc_cpio(items: list[tuple[str, int, bytes]]) -> bytes:
    """Build an uncompressed SVR4 `newc` (`070701`) cpio initramfs archive in pure Python.

    Each item is `(rel_path_without_leading_slash, mode_int, file_bytes_or_empty_for_dir)`.
    """
    out = bytearray()

    def _pad4(buf: bytearray) -> None:
        rem = len(buf) % 4
        if rem:
            buf.extend(b"\x00" * (4 - rem))

    inode = 300000
    for name, mode, data in items:
        clean_name = name.lstrip("/")
        if not clean_name or "\x00" in clean_name:
            raise RuntimeError(f"invalid cpio entry name: {name!r}")
        inode += 1
        is_dir = (mode & 0o170000) == 0o040000
        filesize = 0 if is_dir else len(data)
        nlink = 2 if is_dir else 1
        name_bytes = clean_name.encode("utf-8") + b"\x00"
        header = (
            "070701"
            f"{inode:08x}"
            f"{mode:08x}"
            f"{0:08x}"  # uid
            f"{0:08x}"  # gid
            f"{nlink:08x}"
            f"{0:08x}"  # mtime
            f"{filesize:08x}"
            f"{0:08x}"  # devmajor
            f"{0:08x}"  # devminor
            f"{0:08x}"  # rdevmajor
            f"{0:08x}"  # rdevminor
            f"{len(name_bytes):08x}"
            f"{0:08x}"  # check
        ).encode("ascii")
        out.extend(header)
        out.extend(name_bytes)
        _pad4(out)
        if filesize:
            out.extend(data)
            _pad4(out)

    trailer_name = b"TRAILER!!!\x00"
    trailer_hdr = (
        "070701"
        + ("00000000" * 11)
        + f"{len(trailer_name):08x}"
        + "00000000"
    ).encode("ascii")
    out.extend(trailer_hdr)
    out.extend(trailer_name)
    _pad4(out)
    # Pad archive to 512-byte block boundary per Linux initramfs convention
    rem512 = len(out) % 512
    if rem512:
        out.extend(b"\x00" * (512 - rem512))
    return bytes(out)


def _require_hex(record: dict[str, object], key: str, size: int, label: str) -> str:
    value = record.get(key)
    if not isinstance(value, str) or len(value) != 2 * size or not re.fullmatch(r"[0-9a-f]+", value):
        raise RuntimeError(f"{label} invalid {key}: expected {size} bytes of lowercase hex")
    return value


def verify_vmgenid_campaign_results(
    *,
    guid_initial: str,
    guid_sibling_a: str,
    guid_sibling_b: str,
    pre: dict[str, object],
    neg_1: dict[str, object],
    neg_2: dict[str, object],
    sib_a: dict[str, object],
    sib_b: dict[str, object],
) -> None:
    """Fail-closed cryptographic & lifecycle verifier for `#6` / `RB-03` / `VAULT-02`."""
    exp_init_le = uuid_to_qemu_le_hex(guid_initial)
    exp_a_le = uuid_to_qemu_le_hex(guid_sibling_a)
    exp_b_le = uuid_to_qemu_le_hex(guid_sibling_b)
    if len({exp_init_le, exp_a_le, exp_b_le}) != 3 or "0" * 32 in {exp_init_le, exp_a_le, exp_b_le}:
        raise RuntimeError("GUIDs must be pairwise distinct and non-zero")

    # 1. Pre-snapshot `/dev/vmgenid` and `OsPlatform::execution_context_token()` check
    pre_pid = pre.get("pid")
    pre_dev = _require_hex(pre, "dev_vmgenid_hex", 16, "pre_snapshot")
    pre_tok = _require_hex(pre, "token_hex", 24, "pre_snapshot")
    if type(pre_pid) is not int or pre_pid <= 1:
        raise RuntimeError(f"invalid pre-snapshot guest PID: {pre_pid!r}")
    if pre_dev != exp_init_le:
        raise RuntimeError(
            f"pre-snapshot /dev/vmgenid mismatch: got {pre_dev!r}, expected {exp_init_le!r}"
        )
    if int.from_bytes(bytes.fromhex(pre_tok[:8]), "little") != pre_pid:
        raise RuntimeError("pre-snapshot token PID does not match guest PID")
    if pre_tok[16:] != exp_init_le:
        raise RuntimeError(
            f"pre-snapshot execution_context_token mismatch: got {pre_tok!r}, expected suffix {exp_init_le!r}"
        )
    for key, size in (("warm256_hex", 32), ("warm512_hex", 64), ("warm_global_hex", 32)):
        _require_hex(pre, key, size, "pre_snapshot")
    restored = (
        ("neg_control_1", neg_1),
        ("neg_control_2", neg_2),
        ("sibling_a", sib_a),
        ("sibling_b", sib_b),
    )
    for label, rec in (("pre_snapshot", pre), *restored):
        for key in ("rbg256_reseed_count", "rbg512_reseed_count"):
            if type(rec.get(key)) is not int:
                raise RuntimeError(f"{label} invalid {key}: expected integer")
    if pre.get("rbg256_reseed_count") != 1 or pre.get("rbg512_reseed_count") != 1:
        raise RuntimeError(f"unexpected pre-snapshot reseed counts: {pre}")

    # 2. All four restored VMs must resume the exact same process without PID change
    for label, rec in restored:
        if type(rec.get("pid")) is not int or rec.get("pid") != pre_pid:
            raise RuntimeError(
                f"{label} PID changed across VM restore: pre={pre_pid}, post={rec.get('pid')}"
            )
        tok = _require_hex(rec, "token_hex", 24, label)
        if tok[:16] != pre_tok[:16]:
            raise RuntimeError(
                f"{label} PID/fork-epoch prefix changed unexpectedly: pre={pre_tok[:16]}, post={tok[:16]}"
            )

    # 3. Negative control (`vmgenid` unchanged == `GUID_INITIAL` across two restores):
    #    - `execution_context_token()` does NOT change,
    #    - `reseed_count` remains `1` (no reseed triggered), and
    #    - deterministic-alpha draws from `ClathrateRbg256`, `ClathrateRbg512`, and
    #      `global_fill_with_alpha` are byte-for-byte IDENTICAL across `neg_1` and `neg_2`!
    for n_label, n_rec in (("neg_control_1", neg_1), ("neg_control_2", neg_2)):
        if n_rec.get("dev_vmgenid_hex") != exp_init_le or n_rec.get("token_hex") != pre_tok:
            raise RuntimeError(f"{n_label} token mutated despite unchanged vmgenid: {n_rec}")
        if n_rec.get("rbg256_reseed_count") != 1 or n_rec.get("rbg512_reseed_count") != 1:
            raise RuntimeError(f"{n_label} unexpectedly reseeded despite unchanged vmgenid: {n_rec}")

    # 4. Positive restores (`sibling_a` with `GUID_A`, `sibling_b` with `GUID_B`):
    #    - `execution_context_token()` reflects `exp_a_le` / `exp_b_le` before any draws,
    #    - `rbg256` and `rbg512` both trigger automatic re-instantiation (`reseed_count == 2`),
    #    - all post-restore streams (`rbg256_det`, `rbg512_det`, `global_det`, `global_fill`,
    #      `rbg256_amb`, `rbg512_amb`) differ between siblings and from both controls.
    for s_label, s_rec, exp_le in (
        ("sibling_a", sib_a, exp_a_le),
        ("sibling_b", sib_b, exp_b_le),
    ):
        if s_rec.get("dev_vmgenid_hex") != exp_le:
            raise RuntimeError(
                f"{s_label} /dev/vmgenid mismatch: got {s_rec.get('dev_vmgenid_hex')!r}, expected {exp_le!r}"
            )
        s_tok = str(s_rec.get("token_hex", ""))
        if s_tok == pre_tok or s_tok[16:] != exp_le:
            raise RuntimeError(
                f"{s_label} execution_context_token failed to rotate to {exp_le!r}: got {s_tok!r}"
            )
        if s_rec.get("rbg256_reseed_count") != 2 or s_rec.get("rbg512_reseed_count") != 2:
            raise RuntimeError(
                f"{s_label} failed to trigger VaultedDrbg re-instantiation (expected reseed_count=2): {s_rec}"
            )

    if sib_a.get("token_hex") == sib_b.get("token_hex"):
        raise RuntimeError("sibling_a and sibling_b execution_context_token values collided")

    for stream_key, size in (
        ("rbg256_det_hex", 32),
        ("rbg512_det_hex", 64),
        ("global_det_hex", 32),
        ("global_fill_hex", 32),
        ("rbg256_amb_hex", 32),
        ("rbg512_amb_hex", 64),
    ):
        n1, n2, a, b = (_require_hex(rec, stream_key, size, label) for label, rec in restored)
        if stream_key.endswith("_det_hex") and n1 != n2:
            raise RuntimeError(f"negative control {stream_key} failed state-identity check")
        if a == b or {a, b} & {n1, n2}:
            raise RuntimeError(f"post-restore stream collision on {stream_key}")


class QmpClient:
    def __init__(self, sock_path: Path, timeout_s: float = 30.0) -> None:
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(timeout_s)
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                self._sock.connect(str(sock_path))
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        self._buf = b""
        greeting = self._read_msg()
        if "QMP" not in greeting:
            raise RuntimeError(f"unexpected QMP greeting: {greeting}")
        self.cmd("qmp_capabilities")

    def _read_msg(self) -> dict[str, object]:
        while b"\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise RuntimeError("QMP socket closed unexpectedly")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        return json.loads(line.decode("utf-8"))

    def cmd(self, execute: str, arguments: dict[str, object] | None = None) -> object:
        payload: dict[str, object] = {"execute": execute}
        if arguments is not None:
            payload["arguments"] = arguments
        self._sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        while True:
            msg = self._read_msg()
            if "event" in msg:
                continue
            if "error" in msg:
                raise RuntimeError(f"QMP {execute} failed: {msg['error']}")
            if "return" in msg:
                return msg["return"]

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


def _connect_unix_retry(sock_path: Path, timeout_s: float = 30.0) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            s.connect(str(sock_path))
            return s
        except OSError:
            if time.monotonic() >= deadline:
                s.close()
                raise
            time.sleep(0.05)


def _build_probe_binary(repo_root: Path) -> Path:
    cargo_bin = shutil.which("cargo")
    if not cargo_bin:
        raise RuntimeError("cargo not found in PATH")
    res = subprocess.run(
        [
            cargo_bin,
            "test",
            "--locked",
            "--no-run",
            "--release",
            "--message-format=json",
            "-p",
            "clathrate-sys",
            "--test",
            "vmgenid_snapshot_probe",
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"cargo test --no-run failed:\n{res.stderr}")
    exes: list[Path] = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if (
            msg.get("reason") == "compiler-artifact"
            and msg.get("target", {}).get("name") == "vmgenid_snapshot_probe"
            and msg.get("executable")
        ):
            exes.append(Path(msg["executable"]))
    if len(exes) != 1:
        raise RuntimeError(f"expected 1 vmgenid_snapshot_probe binary, found {exes}")
    return exes[0]


def _build_guest_module_and_initramfs(
    probe_bin: Path,
    kernel_release: str,
    work_dir: Path,
) -> Path:
    kbuild_dir = Path(f"/lib/modules/{kernel_release}/build")
    if not kbuild_dir.is_dir():
        raise RuntimeError(
            f"missing kernel headers directory {kbuild_dir}; install linux-headers-{kernel_release}"
        )

    mod_dir = work_dir / "kmod"
    mod_dir.mkdir(parents=True, exist_ok=True)
    (mod_dir / "clathrate_vmgenid_dev.c").write_text(GUEST_KERNEL_MODULE_C)
    (mod_dir / "Makefile").write_text("obj-m += clathrate_vmgenid_dev.o\n")

    res_ko = subprocess.run(
        ["make", "-C", str(kbuild_dir), f"M={mod_dir}", "modules"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res_ko.returncode != 0:
        raise RuntimeError(
            f"building clathrate_vmgenid_dev.ko failed:\nstdout:\n{res_ko.stdout}\nstderr:\n{res_ko.stderr}"
        )
    ko_path = mod_dir / "clathrate_vmgenid_dev.ko"
    if not ko_path.is_file():
        raise RuntimeError(f"expected kernel module missing at {ko_path}")

    init_c = work_dir / "guest_init.c"
    init_bin = work_dir / "init"
    init_c.write_text(GUEST_INIT_C)
    cc_bin = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc_bin:
        raise RuntimeError("C compiler (cc/gcc/clang) required to compile guest /init")
    subprocess.run(
        [cc_bin, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", str(init_c), "-o", str(init_bin)],
        check=True,
    )

    # Collect dynamic shared libraries required by both `/init` and `/bin/vmgenid_snapshot_probe`
    libs: dict[str, Path] = {}
    for elf in (init_bin, probe_bin):
        ldd_out = subprocess.check_output(["ldd", str(elf)], text=True)
        for guest_path, host_real in parse_ldd_library_paths(ldd_out):
            libs[guest_path] = host_real

    dirs_needed: set[str] = {"bin", "dev", "lib", "lib/modules", "proc", "sys"}
    for gp in libs:
        parent = Path(gp.lstrip("/")).parent.as_posix()
        cur = Path()
        for part in Path(parent).parts:
            cur = cur / part
            dirs_needed.add(cur.as_posix())

    cpio_items: list[tuple[str, int, bytes]] = []
    for d in sorted(dirs_needed):
        cpio_items.append((d, 0o040755, b""))
    cpio_items.append(("init", 0o100755, init_bin.read_bytes()))
    cpio_items.append(("bin/vmgenid_snapshot_probe", 0o100755, probe_bin.read_bytes()))
    cpio_items.append(("lib/modules/clathrate_vmgenid_dev.ko", 0o100644, ko_path.read_bytes()))
    for gp, hp in sorted(libs.items()):
        cpio_items.append((gp.lstrip("/"), 0o100755, hp.read_bytes()))

    initrd_path = work_dir / "initramfs.cpio"
    initrd_path.write_bytes(build_newc_cpio(cpio_items))
    return initrd_path


def _qemu_base_cmd(
    qemu_bin: str,
    kernel_path: Path,
    initrd_path: Path,
    guid: str,
    ser_sock: Path,
    qmp_sock: Path,
) -> list[str]:
    return [
        qemu_bin,
        "-machine",
        "q35,accel=kvm:tcg",
        "-cpu",
        "max",
        "-smp",
        "1",
        "-m",
        "256M",
        "-display",
        "none",
        "-no-reboot",
        "-device",
        f"vmgenid,guid={guid}",
        "-kernel",
        str(kernel_path),
        "-initrd",
        str(initrd_path),
        "-append",
        "console=ttyS0,115200 panic=-1 nokaslr module.sig_enforce=0 rdinit=/init",
        "-chardev",
        f"socket,id=ser0,path={ser_sock},server=on,wait=off",
        "-serial",
        "chardev:ser0",
        "-qmp",
        f"unix:{qmp_sock},server=on,wait=off",
    ]


def _capture_vm_snapshot(
    qemu_bin: str,
    kernel_path: Path,
    initrd_path: Path,
    vmstate_path: Path,
    guid_initial: str,
) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="clathrate-qmp-") as sock_dir:
        sdir = Path(sock_dir)
        ser_sock = sdir / "ser.sock"
        qmp_sock = sdir / "qmp.sock"
        cmd = [
            *_qemu_base_cmd(qemu_bin, kernel_path, initrd_path, guid_initial, ser_sock, qmp_sock),
            "-S",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        qmp: QmpClient | None = None
        ser: socket.socket | None = None
        serial_log = ""
        try:
            qmp = QmpClient(qmp_sock, timeout_s=30.0)
            ser = _connect_unix_retry(ser_sock, timeout_s=30.0)
            ser.settimeout(2.0)
            qmp.cmd("cont")
            deadline = time.monotonic() + 60.0
            pre_record: dict[str, object] | None = None
            early_abort: str | None = None
            buf = ""
            while time.monotonic() < deadline:
                try:
                    chunk = ser.recv(4096)
                except TimeoutError:
                    if proc.poll() is not None:
                        break
                    continue
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                serial_log += text
                buf += text
                while "\n" in buf:
                    ln, buf = buf.split("\n", 1)
                    ln_s = ln.strip()
                    pre_json = extract_marker_payload(ln_s, PRE_MARKER)
                    if pre_json is not None:
                        pre_record = json.loads(pre_json)
                        break
                    if extract_marker_payload(ln_s, EXIT_MARKER) is not None or "Kernel panic" in ln_s:
                        early_abort = ln_s
                        break
                if pre_record is not None or early_abort is not None:
                    break

            if pre_record is None:
                if proc.poll() is None:
                    proc.kill()
                _, stderr_txt = proc.communicate(timeout=5)
                raise RuntimeError(
                    f"guest did not emit {PRE_MARKER!r} (abort={early_abort!r}).\n"
                    f"serial_log:\n{serial_log}\nqemu_stderr:\n{stderr_txt}"
                )

            qmp.cmd("stop")
            qmp.cmd("migrate", {"uri": f"exec:cat > {shlex.quote(str(vmstate_path))}"})
            mig_deadline = time.monotonic() + 60.0
            while time.monotonic() < mig_deadline:
                st = qmp.cmd("query-migrate")
                if not isinstance(st, dict):
                    raise RuntimeError(f"unexpected query-migrate response: {st}")
                mstatus = st.get("status")
                if mstatus == "completed":
                    break
                if mstatus in ("failed", "cancelled"):
                    raise RuntimeError(f"QEMU snapshot migration failed: {st}")
                time.sleep(0.05)
            else:
                raise RuntimeError("timed out waiting for QEMU snapshot migration to complete")

            qmp.cmd("quit")
            proc.wait(timeout=15)
            if not vmstate_path.is_file() or vmstate_path.stat().st_size < 65536:
                raise RuntimeError(f"saved VM state {vmstate_path} missing or unexpectedly small")
            return pre_record
        finally:
            if ser is not None:
                ser.close()
            if qmp is not None:
                qmp.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def _restore_and_collect(
    qemu_bin: str,
    kernel_path: Path,
    initrd_path: Path,
    vmstate_path: Path,
    guid: str,
    label: str,
) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="clathrate-qmp-") as sock_dir:
        sdir = Path(sock_dir)
        ser_sock = sdir / "ser.sock"
        qmp_sock = sdir / "qmp.sock"
        cmd = [
            *_qemu_base_cmd(qemu_bin, kernel_path, initrd_path, guid, ser_sock, qmp_sock),
            "-incoming",
            "defer",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        qmp: QmpClient | None = None
        ser: socket.socket | None = None
        serial_log = ""
        try:
            qmp = QmpClient(qmp_sock, timeout_s=30.0)
            ser = _connect_unix_retry(ser_sock, timeout_s=30.0)
            qmp.cmd("migrate-incoming", {"uri": f"exec:cat {shlex.quote(str(vmstate_path))}"})

            run_deadline = time.monotonic() + 60.0
            while time.monotonic() < run_deadline:
                st = qmp.cmd("query-status")
                if isinstance(st, dict):
                    cur_status = st.get("status")
                    if cur_status == "running":
                        break
                    if cur_status in ("paused", "postmigrate"):
                        qmp.cmd("cont")
                        st_after = qmp.cmd("query-status")
                        if isinstance(st_after, dict) and st_after.get("status") == "running":
                            break
                time.sleep(0.05)
            else:
                _, stderr_txt = ("", "")
                if proc.poll() is not None:
                    _, stderr_txt = proc.communicate(timeout=5)
                raise RuntimeError(
                    f"[{label}] guest did not reach running state after migrate-incoming (last={st!r}, stderr={stderr_txt!r})"
                )

            # Allow restored guest kernel to service `_GPE._E05` ACPI notify / jiffy poll
            time.sleep(0.20)
            ser.settimeout(2.0)
            ser.sendall(b"RESUME\n")

            deadline = time.monotonic() + 45.0
            post_record: dict[str, object] | None = None
            exit_rc: int | None = None
            buf = ""
            while time.monotonic() < deadline:
                try:
                    chunk = ser.recv(4096)
                except TimeoutError:
                    if proc.poll() is not None:
                        break
                    continue
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                serial_log += text
                buf += text
                while "\n" in buf:
                    ln, buf = buf.split("\n", 1)
                    ln_s = ln.strip()
                    post_json = extract_marker_payload(ln_s, POST_MARKER)
                    if post_json is not None:
                        post_record = json.loads(post_json)
                    exit_tail = extract_marker_payload(ln_s, EXIT_MARKER)
                    if exit_tail is not None:
                        m_rc = re.match(r"^rc=(-?\d+)\b", exit_tail)
                        if m_rc:
                            exit_rc = int(m_rc.group(1))
                if post_record is not None and exit_rc is not None:
                    break

            try:
                qmp.cmd("quit")
            except Exception:
                pass
            proc.wait(timeout=15)
            if post_record is None or exit_rc != 0:
                raise RuntimeError(
                    f"[{label}] post-restore probe failed (exit_rc={exit_rc}):\nserial_log:\n{serial_log}"
                )
            return post_record
        finally:
            if ser is not None:
                ser.close()
            if qmp is not None:
                qmp.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def _discover_kernel_and_release(
    explicit_kernel: Path | None,
    explicit_release: str | None,
) -> tuple[Path, str]:
    if explicit_kernel is not None and explicit_release is not None:
        return explicit_kernel, explicit_release

    candidates: list[str] = []
    if explicit_release:
        candidates.append(explicit_release)
    candidates.append(platform.uname().release)
    modules_root = Path("/lib/modules")
    if modules_root.is_dir():
        for entry in sorted(modules_root.iterdir(), reverse=True):
            if entry.is_dir() and entry.name not in candidates:
                candidates.append(entry.name)

    for rel in candidates:
        vmlinuz = explicit_kernel or Path(f"/boot/vmlinuz-{rel}")
        kbuild = Path(f"/lib/modules/{rel}/build")
        if vmlinuz.is_file() and os.access(vmlinuz, os.R_OK) and kbuild.is_dir():
            return vmlinuz, rel

    krel = explicit_release or platform.uname().release
    vmlinuz = explicit_kernel or Path(f"/boot/vmlinuz-{krel}")
    raise RuntimeError(
        f"no readable (/boot/vmlinuz-<rel>, /lib/modules/<rel>/build) pair found (checked {candidates}); "
        f"ensure linux-headers are installed and `/boot/vmlinuz-*` is readable (`sudo chmod a+r /boot/vmlinuz-*`)"
    )


def run_live_qemu_campaign(
    repo_root: Path,
    work_dir: Path,
    kernel_path: Path | None,
    kernel_release: str | None,
    json_out: Path | None,
) -> None:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "amd64"):
        raise RuntimeError(
            f"live QEMU vmgenid campaign requires Linux x86_64 host (got {sys.platform}/{platform.machine()})"
        )

    qemu_bin = shutil.which("qemu-system-x86_64")
    if not qemu_bin:
        raise RuntimeError("qemu-system-x86_64 not found in PATH; install `qemu-system-x86`")

    vmlinuz, krel = _discover_kernel_and_release(kernel_path, kernel_release)

    work_dir.mkdir(parents=True, exist_ok=True)
    probe_bin = _build_probe_binary(repo_root)
    initrd_path = _build_guest_module_and_initramfs(probe_bin, krel, work_dir)
    t0 = time.monotonic()
    # Guest RAM includes the warmed generator state. Keep it private and transient.
    with tempfile.TemporaryDirectory(dir=work_dir, prefix="snapshot-") as snapshot_dir:
        vmstate_path = Path(snapshot_dir) / "vmstate.bin"
        pre = _capture_vm_snapshot(qemu_bin, vmlinuz, initrd_path, vmstate_path, GUID_INITIAL)
        neg_1 = _restore_and_collect(qemu_bin, vmlinuz, initrd_path, vmstate_path, GUID_INITIAL, "neg_control_1")
        neg_2 = _restore_and_collect(qemu_bin, vmlinuz, initrd_path, vmstate_path, GUID_INITIAL, "neg_control_2")
        sib_a = _restore_and_collect(qemu_bin, vmlinuz, initrd_path, vmstate_path, GUID_SIBLING_A, "sibling_a")
        sib_b = _restore_and_collect(qemu_bin, vmlinuz, initrd_path, vmstate_path, GUID_SIBLING_B, "sibling_b")
    elapsed_s = round(time.monotonic() - t0, 2)

    verify_vmgenid_campaign_results(
        guid_initial=GUID_INITIAL,
        guid_sibling_a=GUID_SIBLING_A,
        guid_sibling_b=GUID_SIBLING_B,
        pre=pre,
        neg_1=neg_1,
        neg_2=neg_2,
        sib_a=sib_a,
        sib_b=sib_b,
    )

    summary = {
        "host_kernel_release": krel,
        "qemu_binary": Path(qemu_bin).name,
        "kvm_available": os.access("/dev/kvm", os.R_OK | os.W_OK),
        "elapsed_seconds": elapsed_s,
        "guid_initial": GUID_INITIAL,
        "guid_sibling_a": GUID_SIBLING_A,
        "guid_sibling_b": GUID_SIBLING_B,
        "pre_snapshot": pre,
        "neg_control_1": neg_1,
        "neg_control_2": neg_2,
        "sibling_a": sib_a,
        "sibling_b": sib_b,
    }
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(summary, indent=2) + "\n")

    print(
        f"[PASS] Live QEMU vmgenid snapshot-restore verified in {elapsed_s:.2f}s "
        f"(pid={pre['pid']}, neg_reseed=1/1 identical, sibling_a/b reseed=2/2 divergent)"
    )


def _expect_raises(fn, substr: str) -> None:
    try:
        fn()
    except RuntimeError as exc:
        if substr not in str(exc):
            raise RuntimeError(f"expected error containing {substr!r}, got: {exc}") from exc
        return
    raise RuntimeError(f"expected RuntimeError containing {substr!r}, but call succeeded")


def run_self_tests() -> None:
    # 1. Exact QEMU `qemu_uuid_bswap` little-endian wire encoding & libtest-prefixed marker check
    le_wire = uuid_to_qemu_le_hex("00112233-4455-6677-8899-aabbccddeeff")
    if le_wire != "33221100554477668899aabbccddeeff":
        raise RuntimeError(f"unexpected QEMU little-endian GUID wire hex: {le_wire}")
    prefixed = 'test vmgenid_guest_probe_entry ... CLATHRATE_VMGENID_PRE_SNAPSHOT {"pid":73}'
    if extract_marker_payload(prefixed, PRE_MARKER) != '{"pid":73}':
        raise RuntimeError("failed to extract marker payload with libtest prefix")

    # 2. Pure-Python SVR4 `newc` cpio builder alignment, header magic, and trailer check
    archive = build_newc_cpio(
        [
            ("bin", 0o040755, b""),
            ("bin/hello", 0o100755, b"clathrate-vmgenid"),
        ]
    )
    if len(archive) % 512 != 0 or not archive.startswith(b"070701") or b"TRAILER!!!\x00" not in archive:
        raise RuntimeError("malformed SVR4 newc cpio archive")
    _expect_raises(lambda: build_newc_cpio([("", 0o100644, b"x")]), "invalid cpio entry name")

    # 3. `ldd` parser handles vdso, usrmerge `/lib64/... => /usr/lib64/...`, and missing libraries
    sample_ldd = (
        "\tlinux-vdso.so.1 (0x00007ffc12345000)\n"
        "\tlibc.so.6 => /etc/hosts (0x00007f0011220000)\n"
        "\t/lib64/ld-linux-x86-64.so.2 => /etc/hosts (0x00007f0033440000)\n"
    )
    parsed_libs = parse_ldd_library_paths(sample_ldd)
    if [p[0] for p in parsed_libs] != ["/etc/hosts", "/lib64/ld-linux-x86-64.so.2"]:
        raise RuntimeError(f"unexpected ldd parse result: {parsed_libs}")
    _expect_raises(
        lambda: parse_ldd_library_paths("\tlibmissing.so => not found\n"),
        "missing shared library in ldd output",
    )

    # 4. Positive campaign verification fixture
    init_le = uuid_to_qemu_le_hex(GUID_INITIAL)
    a_le = uuid_to_qemu_le_hex(GUID_SIBLING_A)
    b_le = uuid_to_qemu_le_hex(GUID_SIBLING_B)
    pid_prefix = "2a00000000000000"  # pid=42, epoch=0

    pre_ok: dict[str, object] = {
        "pid": 42,
        "warm256_hex": "01" * 32,
        "warm512_hex": "02" * 64,
        "warm_global_hex": "03" * 32,
        "dev_vmgenid_hex": init_le,
        "token_hex": pid_prefix + init_le,
        "rbg256_reseed_count": 1,
        "rbg512_reseed_count": 1,
    }
    neg_1_ok: dict[str, object] = {
        "pid": 42,
        "dev_vmgenid_hex": init_le,
        "token_hex": pid_prefix + init_le,
        "rbg256_reseed_count": 1,
        "rbg512_reseed_count": 1,
        "rbg256_det_hex": "11" * 32,
        "rbg512_det_hex": "22" * 64,
        "global_det_hex": "33" * 32,
        "global_fill_hex": "44" * 32,
        "rbg256_amb_hex": "55" * 32,
        "rbg512_amb_hex": "66" * 64,
    }
    neg_2_ok = dict(neg_1_ok)
    neg_2_ok["global_fill_hex"] = "45" * 32  # ambient empty-alpha may differ on monotonic ns
    sib_a_ok: dict[str, object] = {
        "pid": 42,
        "dev_vmgenid_hex": a_le,
        "token_hex": pid_prefix + a_le,
        "rbg256_reseed_count": 2,
        "rbg512_reseed_count": 2,
        "rbg256_det_hex": "a1" * 32,
        "rbg512_det_hex": "a2" * 64,
        "global_det_hex": "a3" * 32,
        "global_fill_hex": "a4" * 32,
        "rbg256_amb_hex": "a5" * 32,
        "rbg512_amb_hex": "a6" * 64,
    }
    sib_b_ok: dict[str, object] = {
        "pid": 42,
        "dev_vmgenid_hex": b_le,
        "token_hex": pid_prefix + b_le,
        "rbg256_reseed_count": 2,
        "rbg512_reseed_count": 2,
        "rbg256_det_hex": "b1" * 32,
        "rbg512_det_hex": "b2" * 64,
        "global_det_hex": "b3" * 32,
        "global_fill_hex": "b4" * 32,
        "rbg256_amb_hex": "b5" * 32,
        "rbg512_amb_hex": "b6" * 64,
    }

    verify_vmgenid_campaign_results(
        guid_initial=GUID_INITIAL,
        guid_sibling_a=GUID_SIBLING_A,
        guid_sibling_b=GUID_SIBLING_B,
        pre=pre_ok,
        neg_1=neg_1_ok,
        neg_2=neg_2_ok,
        sib_a=sib_a_ok,
        sib_b=sib_b_ok,
    )

    # 5. Negative: zero `/dev/vmgenid` before snapshot rejected
    bad_pre = dict(pre_ok, dev_vmgenid_hex="0" * 32)
    _expect_raises(
        lambda: verify_vmgenid_campaign_results(
            guid_initial=GUID_INITIAL,
            guid_sibling_a=GUID_SIBLING_A,
            guid_sibling_b=GUID_SIBLING_B,
            pre=bad_pre,
            neg_1=neg_1_ok,
            neg_2=neg_2_ok,
            sib_a=sib_a_ok,
            sib_b=sib_b_ok,
        ),
        "pre-snapshot /dev/vmgenid mismatch",
    )

    # 6. Negative: PID changed on restore rejected
    bad_pid = dict(sib_a_ok, pid=99)
    _expect_raises(
        lambda: verify_vmgenid_campaign_results(
            guid_initial=GUID_INITIAL,
            guid_sibling_a=GUID_SIBLING_A,
            guid_sibling_b=GUID_SIBLING_B,
            pre=pre_ok,
            neg_1=neg_1_ok,
            neg_2=neg_2_ok,
            sib_a=bad_pid,
            sib_b=sib_b_ok,
        ),
        "PID changed across VM restore",
    )

    # 7. Negative: negative-control deterministic output drift rejected (cannot pass trivially!)
    bad_neg2 = dict(neg_2_ok, rbg256_det_hex="ff" * 32)
    _expect_raises(
        lambda: verify_vmgenid_campaign_results(
            guid_initial=GUID_INITIAL,
            guid_sibling_a=GUID_SIBLING_A,
            guid_sibling_b=GUID_SIBLING_B,
            pre=pre_ok,
            neg_1=neg_1_ok,
            neg_2=bad_neg2,
            sib_a=sib_a_ok,
            sib_b=sib_b_ok,
        ),
        "negative control rbg256_det_hex failed state-identity check",
    )

    # 8. Negative: sibling token fails to rotate rejected
    bad_tok = dict(sib_a_ok, token_hex=pid_prefix + init_le)
    _expect_raises(
        lambda: verify_vmgenid_campaign_results(
            guid_initial=GUID_INITIAL,
            guid_sibling_a=GUID_SIBLING_A,
            guid_sibling_b=GUID_SIBLING_B,
            pre=pre_ok,
            neg_1=neg_1_ok,
            neg_2=neg_2_ok,
            sib_a=bad_tok,
            sib_b=sib_b_ok,
        ),
        "execution_context_token failed to rotate",
    )

    # 9. Negative: missing `reseed_count` increment on sibling restore rejected
    bad_reseed = dict(sib_b_ok, rbg512_reseed_count=1)
    _expect_raises(
        lambda: verify_vmgenid_campaign_results(
            guid_initial=GUID_INITIAL,
            guid_sibling_a=GUID_SIBLING_A,
            guid_sibling_b=GUID_SIBLING_B,
            pre=pre_ok,
            neg_1=neg_1_ok,
            neg_2=neg_2_ok,
            sib_a=sib_a_ok,
            sib_b=bad_reseed,
        ),
        "failed to trigger VaultedDrbg re-instantiation",
    )

    # 10. Negative: sibling `global_fill` output collision rejected
    bad_col = dict(sib_b_ok, global_fill_hex=sib_a_ok["global_fill_hex"])
    _expect_raises(
        lambda: verify_vmgenid_campaign_results(
            guid_initial=GUID_INITIAL,
            guid_sibling_a=GUID_SIBLING_A,
            guid_sibling_b=GUID_SIBLING_B,
            pre=pre_ok,
            neg_1=neg_1_ok,
            neg_2=neg_2_ok,
            sib_a=sib_a_ok,
            sib_b=bad_col,
        ),
        "post-restore stream collision on global_fill_hex",
    )

    for pre_case, neg_case, sib_case, error in (
        (dict(pre_ok, warm512_hex="00" * 32), neg_2_ok, sib_a_ok, "invalid warm512_hex"),
        (dict(pre_ok, token_hex="00" * 8 + init_le), neg_2_ok, sib_a_ok, "token PID"),
        (dict(pre_ok, rbg256_reseed_count=True), neg_2_ok, sib_a_ok, "invalid rbg256_reseed_count"),
        (pre_ok, neg_2_ok, dict(sib_a_ok, pid=42.0), "PID changed"),
        (pre_ok, neg_2_ok, dict(sib_a_ok, rbg256_det_hex="ff" * 33), "invalid rbg256_det_hex"),
        (pre_ok, dict(neg_2_ok, global_fill_hex=None), sib_a_ok, "neg_control_2 invalid global_fill_hex"),
        (pre_ok, neg_2_ok, dict(sib_a_ok, global_fill_hex=neg_2_ok["global_fill_hex"]),
         "post-restore stream collision on global_fill_hex"),
    ):
        _expect_raises(
            lambda: verify_vmgenid_campaign_results(
                guid_initial=GUID_INITIAL, guid_sibling_a=GUID_SIBLING_A, guid_sibling_b=GUID_SIBLING_B,
                pre=pre_case, neg_1=neg_1_ok, neg_2=neg_case, sib_a=sib_case, sib_b=sib_b_ok,
            ),
            error,
        )

    print("qemu_vmgenid_runner self-test passed: 17 positive/negative protocol, cpio & divergence regressions OK")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="path to repository root",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="working directory for guest module/initramfs/snapshot (default: <repo>/target/qemu-vmgenid)",
    )
    parser.add_argument(
        "--kernel",
        type=Path,
        default=None,
        help="explicit path to host vmlinuz image (default: /boot/vmlinuz-$(uname -r))",
    )
    parser.add_argument(
        "--kernel-release",
        default=None,
        help="explicit kernel release for /lib/modules/<release>/build (default: uname -r)",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="optional path to write structured JSON campaign summary",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--run",
        action="store_true",
        help="execute live Linux QEMU -device vmgenid snapshot-restore test",
    )
    mode.add_argument(
        "--self-test",
        action="store_true",
        help="run offline positive/negative runner & verifier regressions",
    )
    args = parser.parse_args()

    if args.self_test:
        run_self_tests()
        return

    repo_root = args.repo_root.resolve()
    work_dir = (
        args.work_dir.resolve()
        if args.work_dir is not None
        else (repo_root / "target" / "qemu-vmgenid")
    )
    run_live_qemu_campaign(
        repo_root=repo_root,
        work_dir=work_dir,
        kernel_path=args.kernel.resolve() if args.kernel is not None else None,
        kernel_release=args.kernel_release,
        json_out=args.json_out.resolve() if args.json_out is not None else None,
    )


if __name__ == "__main__":
    main()
