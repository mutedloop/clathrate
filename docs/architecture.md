# How a request becomes bytes

[Documentation](README.md) / Architecture

The [system crate](../clathrate-sys/README.md) owns platform integration.
The [core](../clathrate-core/README.md) implements the deterministic
operations. The [C interface](../clathrate-ffi/README.md) calls the same
engines rather than implementing a second generator.

## A shared request

1. **Select state.** A call to `global_fill` selects a shard in the process
   pool. Each shard owns an XDRBG-256 engine and serializes access to its state.
2. **Check whether to reseed.** Initialization, process context changes or
   reseed limits can require fresh input. Ordinary calls need not collect
   fresh input every time.
3. **Collect and monitor sources.** The system can use OS randomness, timing
   jitter, available hardware instructions and configured sources. Health
   checks look for specific failures such as stuck or overly frequent values.
   Passing a check does not measure unpredictability.
4. **Condition the input.** The accumulator frames contributions, checks
   source requirements and uses SHA3-512 to derive seed material. Combining
   sources does not create entropy that was absent from the inputs.
5. **Generate and update state.** The generator produces bytes in bounded
   chunks and replaces its state. Typed helpers turn bytes into values such
   as a uniform index. Errors must reach the caller before it uses the output.

## Where to read the code

| Question | Implementation |
| --- | --- |
| When is an engine initialized or reseeded? | [Engine and pool](../clathrate-sys/src/engine.rs) |
| Where does live input come from? | [Sources](../clathrate-sys/src/sources.rs) |
| How are samples monitored? | [Health checks](../clathrate-core/src/health.rs) |
| How is generator memory managed? | [Protected pages](../clathrate-sys/src/secure_page.rs) |
| How are bytes and bounded integers produced? | [Generator](../clathrate-core/src/lib.rs) and [sampling](../clathrate-core/src/rng.rs) |

## Glossary

| Term | Meaning here |
| --- | --- |
| RBG | Random bit generator. Its byte-oriented interface can report failure. |
| RNG | Random number generator. Provides values such as integers and floats. |
| DRBG | Deterministic random bit generator. Its output depends on state and inputs. |
| XOF / XDRBG | An extendable-output function and a DRBG built around one. |
| RCT / APT | Repetition Count Test and Adaptive Proportion Test, two source health checks. |
| Quorum | A policy about which sources must contribute, not a measurement of their entropy. |
| Reseed | Update generator state using fresh seed material. |
| Additional input (`alpha`) | Caller-provided context; not a replacement for a seed. |

For derivations, see [mathematical notes](PROOFS_AND_MATH.md). For what
was actually checked, see the [assurance index](assurance/README.md).
