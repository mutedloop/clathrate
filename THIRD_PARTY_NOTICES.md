# Third-party notices

The [Clathrate copyright notice](NOTICE) covers original project work.
The following material has separate origins. References to upstream projects
and standards do not imply endorsement or certification.

## leancrypto test vectors

The [core tests](clathrate-core/src/lib.rs) include selected expected outputs
(`EXP1`, `EXP83`, `EXP84`) from the following leancrypto files, represented
as Rust test data:

- [xdrbg256_tester.c](https://github.com/smuellerdd/leancrypto/blob/ae226383c45583ce0718c584a3cba69340ac4aad/drng/tests/xdrbg256_tester.c)
- [xdrbg512_tester.c](https://github.com/smuellerdd/leancrypto/blob/ae226383c45583ce0718c584a3cba69340ac4aad/drng/tests/xdrbg512_tester.c)

The upstream [license file](https://github.com/smuellerdd/leancrypto/blob/ae226383c45583ce0718c584a3cba69340ac4aad/LICENSE)
and [BSD terms](https://github.com/smuellerdd/leancrypto/blob/ae226383c45583ce0718c584a3cba69340ac4aad/LICENSE.bsd)
are pinned to the revision used in the [conformance report](docs/CONFORMANCE_S2_REPORT.md).
The BSD notice for this material follows.

```text
Copyright (C) 2023 - 2026, Stephan Mueller <smueller@chronox.de>

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright
       notice, this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above
       copyright notice, this list of conditions and the following
       disclaimer in the documentation and/or other materials provided
       with the distribution.

    3. The name of the author may not be used to endorse or promote
       products derived from this software without specific prior
       written permission.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

## leancrypto differential harness C sources

The isolated out-of-workspace [differential fuzzing harness](fuzz/README.md)
(`publish = false`; never linked into `clathrate-core`, `clathrate-sys`, or
`clathrate-ffi`) compiles `91` SHA-256-pinned C source, header, and `.in`
template files from `smuellerdd/leancrypto` at commit
`ae226383c45583ce0718c584a3cba69340ac4aad` (see [fuzz/build.rs](fuzz/build.rs)):

- `89` files carry no separate per-file SPDX tag and are used under the
  upstream repository's `BSD-3-Clause` option ([LICENSE](https://github.com/smuellerdd/leancrypto/blob/ae226383c45583ce0718c584a3cba69340ac4aad/LICENSE)
  and [LICENSE.bsd](https://github.com/smuellerdd/leancrypto/blob/ae226383c45583ce0718c584a3cba69340ac4aad/LICENSE.bsd),
  reproduced above, `Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>`).
- `2` files — [hash/src/hash.c](https://github.com/smuellerdd/leancrypto/blob/ae226383c45583ce0718c584a3cba69340ac4aad/hash/src/hash.c)
  and [hash/src/hash_alg_status.c](https://github.com/smuellerdd/leancrypto/blob/ae226383c45583ce0718c584a3cba69340ac4aad/hash/src/hash_alg_status.c) —
  carry explicit `SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause` headers,
  for which Clathrate elects the permissive `BSD-2-Clause` license:

```text
Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright
       notice, this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above
       copyright notice, this list of conditions and the following
       disclaimer in the documentation and/or other materials provided
       with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

## NIST test data

The [conformance tests](clathrate-core/tests/cryptographic_conformance.rs)
use examples and byte-oriented test vectors published by the US National
Institute of Standards and Technology (NIST), including SHA3-512 and SHAKE256
examples and CAVS 19.0 test cases. See the [NIST examples](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values)
and [CAVP test vectors](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing).
The [source inventory](docs/CONFORMANCE_S2_REPORT.md) identifies the files,
checksums and selected cases. Running these tests is not NIST validation.

## Dependencies and redistribution

The [dependency inventory](docs/AUDIT_PACKAGE_S8.md#4-dependency--license-inventory-sbom)
records the locked packages, including optional and development dependencies.
It is not a bundle of their license texts. Before distributing binaries,
vendored sources or individual crates, check what the artifact actually
contains and include the required licenses and notices for those components.
