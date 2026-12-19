# SPDX-FileCopyrightText: 2026 mutedloop
# SPDX-License-Identifier: Apache-2.0

"""Replay the S4 assessment on a trusted local campaign bundle (Python 3.10+)."""

import argparse
import hashlib
import json
import signal
import subprocess
from pathlib import Path


def campaign():
    for profile, low, xor in [
        ("release_default", "1.335513", "2.766976"),
        ("release_bg_hint", "0.509540", "0.766339"),
        ("debug_default", "2.276846", "7.048886"),
    ]:
        release = profile.startswith("release")
        default = profile == "release_default"
        streams = ["jitter_le_stream", "jitter_u64_lsb0", "jitter_u64_msb7",
                   "jitter_u64_xor8", "timer_b2b_delta_u8", "harness_subround_delta_u8",
                   "harness_subround_lsb_1b"]
        if release:
            streams.extend(f"jitter_seq_t{i}_u64_{lane}" for i in range(1, 5)
                           for lane in ("lsb0", "xor8"))
        if default:
            streams.extend(["control_mod25_le_stream", "control_mod25_u64_lsb0",
                            "control_mod25_u64_xor8"])
        for stream in streams:
            yield profile, stream, "non_iid", None
        if release:
            iid = ["jitter_u64_lsb0", "jitter_u64_xor8"]
            if default:
                iid.extend(["jitter_le_stream", "harness_subround_lsb_1b"])
            for stream in iid:
                yield profile, stream, "iid", "full1M_chisqr_lrs"
                yield profile, stream, "iid", "L10000"

        # Fixed inputs from report section 4.5, not inferred credits for new hardware.
        for matrix in (["exec_cold", "exec_post1024"] if release else []) + ["inproc_cold"]:
            yield profile, f"jitter_{matrix}_lsb0", "restart", low
            yield profile, f"jitter_{matrix}_xor8", "restart", xor
            if default or (release and matrix != "exec_cold"):
                yield profile, f"jitter_{matrix}_xor8", "restart", "0.500000"
        if default:
            yield profile, "control_mod25_restart_xor8", "restart", "0.500000"
        if not release:
            yield profile, "jitter_inproc_cold_lsb0", "restart", "0.500000"


def run(command, cwd, log, partial):
    with log.open("xb") as output:
        if not partial:
            return subprocess.run(command, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                                  timeout=600).returncode
        # With -v, upstream flushes this marker after chi-square and LRS.
        with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as proc:
            try:
                for line in proc.stdout:
                    output.write(line)
                    if b"Beginning permutation tests" in line:
                        proc.terminate()
                        return proc.wait(timeout=10)
                raise RuntimeError(f"missing permutation boundary: {log}")
            finally:
                if proc.poll() is None:
                    proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("output", type=Path, help="new directory, separate from archived logs")
    args = parser.parse_args()
    root = args.bundle.resolve()
    jobs = list(campaign())
    if len(set(jobs)) != 73 or len(jobs) != 73:
        raise RuntimeError("unexpected S4 campaign shape")
    for profile in sorted({job[0] for job in jobs}):
        folder = root / "captures" / profile
        expected = json.loads((folder / "capture_summary.json").read_text())["sha256"]
        actual = {}
        for path in folder.glob("*.bin"):
            data = path.read_bytes()
            if len(data) != 1_000_000:
                raise ValueError(f"wrong sample count: {path}")
            actual[path.name] = hashlib.sha256(data).hexdigest()
        required = {s + "_1M.bin" for p, s, _, _ in jobs if p == profile}
        if actual != expected or not required <= actual.keys() or len(actual) != (13 if profile == "debug_default" else 25):
            raise ValueError(f"capture manifest mismatch: {profile}")

    args.output.mkdir(mode=0o700)
    failures = []
    with (args.output / "runs.jsonl").open("x") as index:
        for profile, stream, kind, option in jobs:
            filename = stream + "_1M.bin"
            bits = "1" if stream.endswith("_1b") else "8"
            partial = option == "full1M_chisqr_lrs"
            suffix = ""
            if kind == "restart":
                flags = ["-n", "-v", filename, bits, option]
                suffix = "__H" + option
            elif kind == "iid":
                flags = ["-i", "-t", "-v"] + ([] if partial else ["-l", "0,10000"]) + [filename, bits]
                suffix = "__" + option
            else:
                flags = ["-i", "-a", "-v", filename, bits]
            command = [str(root / "tools" / ("ea_" + kind)), *flags]
            log = args.output / kind / f"{profile}__{filename}{suffix}.{kind}.txt"
            log.parent.mkdir(exist_ok=True)
            rc = run(command, root / "captures" / profile, log, partial)
            text = log.read_text()
            if kind == "restart":
                valid = ((rc == 0 and "Validation Test Passed" in text)
                         or (rc == 255 and ("Validation Testing Failed" in text
                                           or "Restart Sanity Check Failed" in text)))
            elif kind == "iid":
                valid = (rc == (-signal.SIGTERM if partial else 0)
                         and "chi square tests" in text and "longest repeated substring test" in text
                         and (partial or "IID permutation tests" in text))
            else:
                valid = rc == 0 and "H_original:" in text
            if not valid:
                raise RuntimeError(f"incomplete assessment (exit {rc}): {log}")
            if rc == 255:
                failures.append(log.name)
            print(json.dumps(dict(profile=profile, command=command, exit=rc, partial=partial)),
                  file=index, flush=True)
    print(f"Completed {len(jobs)} invocations. Restart rejections: {failures}")


if __name__ == "__main__":
    main()
