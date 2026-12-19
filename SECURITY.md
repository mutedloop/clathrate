# Security Policy

## Supported Versions

Support here means accepting security reports, not production qualification.
Clathrate is experimental. Read the [security assumptions and limits](docs/security.md)
before evaluating it.

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected cryptographic, side-channel, memory-safety, or entropy-health vulnerabilities.

On the upstream GitHub repository, choose **Security → Report a vulnerability**
to submit a private report. If that option is missing, do not post details
publicly. Ask a maintainer to enable private reporting without disclosing
the issue. A fork may have different reporting settings.

When reporting, please include:

1. Affected crate(s) (`clathrate-core`, `clathrate-sys`, or `clathrate-ffi`) and target platform/architecture.
2. A minimal proof of concept or reproduction steps.
3. Impact assessment (e.g., state recovery, fork/VM-clone stream reuse, SP 800-90B health-gate bypass, timing side channel, or FFI memory unsafety).

Use synthetic inputs. Never include real seeds, keys, raw production entropy
or live generator state. The [assurance index](docs/assurance/README.md)
describes the scope of testing and open release blockers.
