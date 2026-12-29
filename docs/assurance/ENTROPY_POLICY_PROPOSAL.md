# Entropy credit and strict hybrid policy proposal

**Draft for independent review.** This is not the behavior of `0.1.0`,
an implementation commitment, or production qualification. The unconditional
compromised-OS claim remains withdrawn. See the [current security limits](../security.md)
and [open qualification gates](POST_S8_ASSURANCE_STATUS.md).

## 1. Unqualified CPU jitter (#19)

Today the built-in jitter source declares 500 millibits per 64-bit sample
and is classified as physical. The collector adds declared credit from
healthy batches to one total. The [S4 report](../ENTROPY_ASSESSMENT_S4_REPORT.md)
does not establish that jitter figure. A health check can reject some
failures; it does not establish an entropy floor or source independence.

**Proposal:** count unqualified jitter as zero for seed eligibility. A healthy
batch may still be mixed as optional input, separately from credit. It must not
raise any entropy total, satisfy an independent-source requirement, or keep
collection spinning when no credited source is making progress.

- **Default:** retain trusted OS input as the basis for seed eligibility.
  Unavailable or failed optional jitter must not turn otherwise sufficient
  trusted input into an error, nor make an insufficient seed acceptable.
- **Strict candidate policy:** a zero-credit batch cannot satisfy the
  independent-credit requirement in section 2. A system without another
  qualified source may be unable to use that policy.
- **Custom sources:** treat a caller's entropy estimate and physical-source
  tag as declarations, not Clathrate qualification. Do not infer credit or
  independence from a tag, source count, or different API names.

Review any future nonzero credit per source and deployment profile. Require a
documented source model, restart and adverse-condition measurements, a
conservative bound for the proposed configuration, an analysis of dependence
on other inputs, and independent review. A positive hardware compatibility
run alone is not that evidence.

Zero-credit accounting is a behavior change even if signatures stay the same:
some configurations would reseed differently or refuse requests. Before
shipping it, document affected configurations and test mixed-zero-credit,
missing/failed jitter, insufficient trusted input, and finite collection when
only zero-credit batches are available.

## 2. Candidate strict hybrid policy (#20)

Apply section 1 first. Today's `strict_hybrid` requires at least two healthy
contributors including a physical one, but the credit total is pooled.
The proposed policy should check **participation** and **qualified independent
credit** separately. Neither successful health tests nor passing both checks
proves protection from an OS that controls the process.

| Condition | Candidate outcome |
| --- | --- |
| Trusted OS, required participation, independently qualified credit meets the profile floor | Eligible to condition and use the seed, subject to ordinary checks. |
| Trusted OS, but required participation missing | Fail with a quorum error; do not fall back to the default policy. |
| Trusted OS and enough participants, but independent credit is missing or below the floor | Fail with insufficient independent credit; unqualified jitter and unqualified custom input cannot make up the difference. |
| OS trust absent or cannot be assumed | Unsupported in the system-backed policy; do not claim resistance or treat successful health checks as restoring OS trust. |
| An optional source fails health checks | Exclude it and reevaluate using only healthy input. |
| A required source is unavailable or fails health checks | Recheck the remaining sources against the same requirements; fail if either requirement is no longer met. |

No numeric independent-credit floor is proposed without a reviewed
qualification profile. Missing qualification is not permission to use a
zero floor. When a seed is refused, do not use the conditioned result or
return output for that request; preserve the existing caller rule to
discard the full output buffer on error.

**Compatibility:** retain the current Rust preset and C ABI behavior in
`0.1.0`. If approved, introduce the stricter semantics explicitly rather
than silently changing existing callers. A future Rust interface should
distinguish unsupported policy/configuration, missing quorum, and
insufficient independent credit. A future C opt-in must preserve existing
numeric codes and entry points; until distinct ABI codes are agreed,
document mapping source/quorum/credit failures to
`CLATHRATE_ERR_ENTROPY_HEALTH`. Do not alter the fail-closed callback contract.

**Acceptance evidence for a future implementation:** exercise each row
with synthetic sources, including source failure after contributing and
recollection without its credit. In Rust verify error category and no
usable output on failure; in C verify matching status and buffer-handling
contract. Check that existing default, `strict_hybrid`, and C callers see
no silent behavior change when they do not opt in.
