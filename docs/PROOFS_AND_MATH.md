# Clathrate: Mathematical Foundations and Verification Evidence

These notes explain the models and calculations behind [Clathrate](../README.md).
Derivations apply only under their stated assumptions. Executable tests check
particular inputs and environments; they do not prove the security of the
complete generator. See the [verification scope](MATH_VERIFICATION_S3_REPORT.md)
and [security limits](security.md) before applying these results.

---

## Table of Contents

1. [Threat model and assumptions](#1-threat-model-and-assumptions)
2. [Post-Quantum Sponge Capacity & ToSC 2024 `XDRBG` Bounds](#2-post-quantum-sponge-capacity--tosc-2024-xdrbg-bounds)
3. [NIST SP 800-90B Health Monitoring & Fixed-Point Mathematics](#3-nist-sp-800-90b-health-monitoring--fixed-point-mathematics)
4. [Multi-Source Framing & `SHA3-512` Conditioning](#4-multi-source-framing--sha3-512-conditioning)
5. [Protected memory and context changes](#5-protected-memory-and-context-changes)
6. [Exact Unbiased Integer & Dyadic Floating-Point Sampling](#6-exact-unbiased-integer--dyadic-floating-point-sampling)
7. [Implementation and test evidence](#7-implementation-and-test-evidence)

---

## 1. Threat model and assumptions

Applications using post-quantum cryptography still need trustworthy randomness.
The following considerations inform the design; they do not establish a
security rating for either implementation.

1. **Grover Search & Multi-Target State Recovery**:
   A quantum adversary running Grover's algorithm searches an $n\text{-bit}$ secret seed or state in $O(2^{n/2})$ queries. Classical 128-bit DRBG states drop to $2^{64}$ quantum work. NIST PQC Security Category 5 (FIPS 203/204/205) requires hardness comparable to AES-256 key search (**256-bit classical security / ~128-bit Grover search**, targeted by `Xdrbg256` in the ideal-XOF model with $\lvert V \rvert = c = 512\text{ bits}$ when seeded with genuine conditional min-entropy $H_{\text{init}} \ge 384\text{ bits}$ and $H_{\text{reseed}} \ge 256\text{ bits}$ per ToSC 2024 Table 2, pending independent cryptanalysis), whereas targeting **256-bit quantum Grover query security** requires $\ge 512\text{-bit}$ seed/reseed min-entropy and $\lvert V \rvert = c = 1024\text{ bits}$ (`Xdrbg512`, non-FIPS `SHAKE512` track).
2. **Copied generator state**: Two copies of a deterministic generator with
   identical state and inputs produce identical output until their paths diverge.
   A fork or VM restore can copy that state.
3. **Source trust**: The system path relies on the OS. Mixing additional
   sources does not establish that they are independent or sufficient.

```mermaid
sequenceDiagram
    autonumber
    participant Hyp as Hypervisor / OS Kernel
    participant Parent as Parent / Snapshot Base (V0)
    participant CloneA as Instance A
    participant CloneB as Instance B

    Note over Parent: Naive Userspace DRBG (No Page Guard / Context Token)
    Parent->>CloneA: fork() or VM Snapshot Restore (copies V0)
    Parent->>CloneB: fork() or VM Snapshot Restore (copies V0)
    CloneA->>CloneA: Generate(V0) -> Key K
    CloneB->>CloneB: Generate(V0) -> IDENTICAL Key K (Catastrophic Reuse)

    Note over Parent: clathrate (MADV_WIPEONFORK + 24-Byte Context Token)
    Hyp->>CloneA: Zeroes canary OR updates PID / atfork / vmgenid
    Hyp->>CloneB: Zeroes canary OR updates PID / atfork / vmgenid
    CloneA->>Hyp: Detects mismatch -> Fresh OS + CPU Jitter Reseed (VA)
    CloneB->>Hyp: Detects mismatch -> Fresh OS + CPU Jitter Reseed (VB)
    CloneA->>CloneA: Generate(VA) -> Unique Key KA
    CloneB->>CloneB: Generate(VB) -> Unique Key KB (KA != KB)
```

---

## 2. Post-Quantum Sponge Capacity & ToSC 2024 `XDRBG` Bounds

### 2.1 Sponge Parameters

`clathrate-core` implements an endian-agnostic, branchless 24-round `Keccak-f[1600]` permutation ($b = 1600\text{ bits} = 200\text{ bytes}$, secret-independent Rust source) with rate $r$ and capacity $c = 1600 - r$:

| Primitive | Rate $r$ (bits / bytes) | Capacity $c$ (bits) | Padding Suffix | Classical Security | Quantum Bounds (Grover Seed/State & Generic QROM $c/3$) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`SHAKE256`** (`Xdrbg256`) | $1088\text{ b / }136\text{ B}$ | $512\text{ b}$ | `0x1F` | $256\text{ bits}$ | Category 5: $128\text{ b}$ Grover at $256\text{ b}$ reseed ($192\text{ b}$ at $384\text{ b}$ init; $256\text{ b}$ state search on $\lvert V \rvert = 512\text{ b}$; $\approx 171\text{ b}$ QROM $c/3$) |
| **`SHAKE512`** (`Xdrbg512`, non-FIPS) | $576\text{ b / }72\text{ B}$ | $1024\text{ b}$ | `0x1F` | $512\text{ bits}$ | $256\text{ b}$ Grover at $\ge 512\text{ b}$ seed/reseed ($512\text{ b}$ state search on $\lvert V \rvert = 1024\text{ b}$; $\approx 341\text{ b}$ QROM $c/3$) |
| **`SHA3-512`** (Conditioner) | $576\text{ b / }72\text{ B}$ | $1024\text{ b}$ | `0x06` | $512\text{ bits}$ preimage / $256\text{ bits}$ collision | $256\text{ bits}$ Grover preimage ($\approx 171\text{ b}$ quantum collision) |

### 2.2 Bijective Domain & Additional-Input Encoding

Per Kelsey, Lucks, and Müller (*"XDRBG: A Proposed Deterministic Random Bit Generator Based on Any XOF"*, IACR ToSC 2024(1), pp. 5–34, Appendix B.2), every XOF invocation appends a single tag byte encoding both the operation domain $n \in \lbrace 0, 1, 2 \rbrace$ and additional-input byte length $\ell = \lvert \alpha \rvert \in [0, 84]$:

```math
\text{encode}(n, \ell) = 85n + \ell \in [0, 254]
```

**Injectivity Proof**: Because $0 \le \ell \le 84 < 85$, Euclidean division of $t = \text{encode}(n, \ell)$ by $85$ uniquely recovers both domain and length:

```math
n = \lfloor t / 85 \rfloor, \qquad \ell = t \bmod 85
```

Thus, for any two suffix-terminated inputs $M_1 \mathbin{\Vert} \alpha_1 \mathbin{\Vert} \text{encode}(n_1, \lvert \alpha_1 \rvert)$ and $M_2 \mathbin{\Vert} \alpha_2 \mathbin{\Vert} \text{encode}(n_2, \lvert \alpha_2 \rvert)$, equality of the final byte forces $n_1 = n_2$ and $\lvert \alpha_1 \rvert = \lvert \alpha_2 \rvert$, which in turn forces $\alpha_1 = \alpha_2$ and $M_1 = M_2$. Domain separation across `INSTANTIATE` ($n=0$), `RESEED` ($n=1$), and `GENERATE` ($n=2$) is therefore strictly collision-free.

### 2.3 State Transitions & Fast-Key-Erasure Chunking

Let $\mathcal{X}(\cdot, L)$ denote squeezing $L$ bytes from the underlying XOF (`SHAKE256` or `SHAKE512`), $\lvert V \rvert$ be the state byte length ($64\text{ B}$ or $128\text{ B}$), and $B_{\max}$ be the maximum output chunk per permutation cycle ($344\text{ B}$ for `Xdrbg256`, $304\text{ B}$ for `Xdrbg512`). Notice that both geometries satisfy exact sponge-block alignment:

```math
\lvert V_{256} \rvert + B_{\max,256} = 64 + 344 = 408 = 3 \times 136\text{ B}
```

```math
\lvert V_{512} \rvert + B_{\max,512} = 128 + 304 = 432 = 6 \times 72\text{ B}
```

The three XDRBG operations are defined as:

```math
\begin{aligned}
\textbf{Instantiate}(\text{seed}, \alpha) &: \quad V \leftarrow \mathcal{X}\!\left(\text{seed} \mathbin{\Vert} \alpha \mathbin{\Vert} \text{encode}(0, \lvert \alpha \rvert),\; \lvert V \rvert\right) \\[6pt]
\textbf{Reseed}(V, \text{seed}, \alpha) &: \quad V \leftarrow \mathcal{X}\!\left(V \mathbin{\Vert} \text{seed} \mathbin{\Vert} \alpha \mathbin{\Vert} \text{encode}(1, \lvert \alpha \rvert),\; \lvert V \rvert\right) \\[6pt]
\textbf{Generate}(V, \alpha, L) &: \quad \text{partition } L = \sum_{i=0}^{m-1} L_i \text{ with } L_i \le B_{\max}: \\
&\quad \text{for } i = 0 \dots m-1: \\
&\qquad \alpha_i = \begin{cases} \alpha & \text{if } i = 0 \\ \varepsilon & \text{if } i > 0 \end{cases} \\
&\qquad (V', O_i) \leftarrow \mathcal{X}\!\left(V \mathbin{\Vert} \alpha_i \mathbin{\Vert} \text{encode}(2, \lvert \alpha_i \rvert),\; \lvert V \rvert + L_i\right) \\
&\qquad V \leftarrow V'
\end{aligned}
```

```mermaid
flowchart LR
    subgraph Chunk0["Chunk 0 (Absorbs Caller Alpha)"]
        V0["State V_0"] --> XOF0["Keccak Sponge XOF"]
        A0["alpha || encode(2, |alpha|)"] --> XOF0
        XOF0 -->|"First |V| bytes (overwrite V_0)"| V1["State V_1"]
        XOF0 -->|"Next <= MAX_CHUNK bytes"| O0["Output Chunk 0"]
    end

    subgraph Chunk1["Chunk 1 (Empty Alpha = 0xAA)"]
        V1 --> XOF1["Keccak Sponge XOF"]
        A1["encode(2, 0) = 170"] --> XOF1
        XOF1 -->|"First |V| bytes (overwrite V_1)"| V2["State V_2"]
        XOF1 -->|"Next <= MAX_CHUNK bytes"| O1["Output Chunk 1"]
    end
```

**Backtracking Resistance Advantage**: Unlike NIST SP 800-90A `CTR_DRBG` (which updates $(K, V)$ only *after* generating up to $64\text{ KiB}$), `XDRBG` overwrites $V$ every $344\text{ B}$ / $304\text{ B}$ and immediately zeroizes the transient sponge lanes on stack drop. Compromising $V_{i+1}$ yields only a one-way XOF image of $V_i$, with distinguishing advantage bounded in the Random Oracle / Ideal-XOF model (ToSC 2024, Theorem 1) by:

```math
\text{Adv}^{\text{drbg}}_{\text{XDRBG}}(\mathcal{A}) \le \frac{Q^2}{2^{c+1}} + \frac{q_{\text{ro}}}{2^{\lvert V \rvert}} + \sum_{j} \frac{q_{\text{ro}}}{2^{h_j}}
```

where $Q$ is total sponge queries, $q_{\text{ro}}$ is adversary oracle queries, $c \in \lbrace 512, 1024 \rbrace$ is sponge capacity, $\lvert V \rvert \in \lbrace 512, 1024 \rbrace$ is state bit-length, and $h_j$ is the min-entropy of seed/reseed input $j$.

---

## 3. NIST SP 800-90B Health Monitoring & Fixed-Point Mathematics

To remain portable to `#![no_std]` microcontrollers, OS kernels, and constant-time builds without soft-float helpers, `clathrate-core` expresses all min-entropy rates in **integer millibits** ($1{,}000\text{ mbit} = 1.000\text{ bit}$):

```math
H = \frac{h_{\text{mbit}}}{1000}, \qquad p = 2^{-H}
```

where $H = H_\infty(X) = -\log_2 \max_{x} \Pr[X = x]$ is the assessed per-sample min-entropy.

### 3.1 Repetition Count Test (`RCT`, SP 800-90B §4.4.1)

A run of $C$ identical consecutive samples occurs with probability at most $p^{C-1} = 2^{-H(C-1)}$ given the initial sample of the run. Requiring false-positive probability $2^{-H(C-1)} \le \alpha = 2^{-e}$ ($e \in \lbrace 20, 50 \rbrace$) gives:

```math
H(C - 1) \ge e \iff C - 1 \ge \frac{1000 \cdot e}{h_{\text{mbit}}} \iff C_{\text{RCT}} = 1 + \left\lceil \frac{1000 \cdot e}{h_{\text{mbit}}} \right\rceil
```

This is evaluated with exact integer ceiling division (`num.div_ceil(den)`), zero rounding error.

### 3.2 Adaptive Proportion Test (`APT`, SP 800-90B §4.4.2)

Over a window of $W \in \lbrace 512, 1024 \rbrace$ samples anchored at $S_0 = A$, NIST SP 800-90B §4.4.2 defines the cutoff $C_{\text{APT}}$ via the binomial tail bound for $X \sim \text{Binomial}(W, p)$ with $p = 2^{-H}$:

```math
C_{\text{APT}} = 1 + \min \left\lbrace k \in \lbrace 0, \dots, W \rbrace \;\middle|\; \sum_{j = k + 1}^{W} \binom{W}{j} p^j (1 - p)^{W - j} \le 2^{-e} \right\rbrace
```

#### Floating-Point-Free Fixed-Point Derivation (`compute_apt_cutoff`)

1. **Compile-time $\ln(2)$ in Q64**: Using $\ln(2) = \ln\left(\frac{1 + 1/3}{1 - 1/3}\right) = 2 \sum_{k=0}^{\infty} \frac{1}{3^{2k+1}(2k+1)}$, $44$ terms converge below $3^{-89} < 2^{-141}$, giving exact 64-bit precision (`LN2_Q64`).
2. **Fractional $2^{-H}$ in Q38 (`pow2_neg_q38`)**: Decompose $h_{\text{mbit}} = 1000q + r$ with $q = \lfloor h_{\text{mbit}} / 1000 \rfloor$ and $r \in [0, 999]$. Then $2^{-H} = 2^{-q} \cdot e^{-x}$ where $x = \frac{r \ln 2}{1000} \in [0, \ln 2)$. Evaluating the alternating Taylor series $e^{-x} = \sum_{i=0}^{18} \frac{(-x)^i}{i!}$ in Q60 ($18! > 6.4 \times 10^{15}$, truncation error $< \frac{(\ln 2)^{19}}{19!} < 10^{-20}$) and right-shifting by $22 + q$ yields $p_{\text{Q38}} = \lfloor 2^{38} \cdot 2^{-H} + \frac{1}{2} \rfloor$.
3. **Overflow-Free Mode-Normalized Binomial Recurrence**:
   Direct evaluation of $\binom{1024}{512} \approx 2^{1019}$ overflows `u128`. Instead, we locate the binomial mode $m = \lfloor (W + 1) p \rfloor$ and anchor $w_m = 2^{78}$, sweeping outward via the exact ratio of adjacent binomial PMF terms:

   ```math
   w_{j-1} = w_j \cdot \frac{j (1 - p)}{(W - j + 1) p}, \qquad w_{j+1} = w_j \cdot \frac{(W - j) p}{(j + 1)(1 - p)}
   ```

   **No-Overflow Invariant**: Since $w_m = 2^{78}$ is the maximum PMF term ($w_j \le 2^{78}$ for all $j$), $j \le W \le 1024 < 2^{11}$, and $p_{\text{Q38}}, q_{\text{Q38}} < 2^{38}$, every numerator satisfies:

   ```math
   w_j \cdot 1024 \cdot 2^{38} \le 2^{78 + 10 + 38} = 2^{126} < 2^{128} - 1 = \texttt{u128::MAX}
   ```

   And the total weight sum satisfies $\sum_{j=0}^{W} w_j \le 1025 \times 2^{78} < 2^{89} \ll 2^{128}$. Verified against exact rational `math.comb` arithmetic in `sp800_90b_rct_and_apt_reference_cutoffs` (`W=512`: $H=0.5 \to 410$, $H=1 \to 311$, $H=2 \to 177$, $H=4 \to 62$, $H=6 \to 25$, $H=8 \to 13$).

### 3.3 Health Monitor State Machine & Mid-Window Fault Prevention

```mermaid
stateDiagram-v2
    [*] --> Startup : Sp90bHealthMonitor.new()
    Startup --> Startup : Sample OK (consecutive_ok < 1024)
    Startup --> Healthy : 1,024 consecutive raw samples OK (discarded)
    Startup --> Quarantined : Any RCT or APT fault (StartupFailed)

    Healthy --> Healthy : Sample OK (credits h_mbit)
    Healthy --> Recovering : Intermittent fault (alpha = 2^-20, strikes <= max)
    Healthy --> Quarantined : Permanent fault (alpha = 2^-50)

    Recovering --> Recovering : Sample OK (consecutive_ok < 1024) or OngoingStuckRun
    Recovering --> Healthy : 1,024 consecutive recovery samples OK
    Recovering --> Quarantined : Permanent fault OR strikes > max_intermittent_strikes

    Quarantined --> Quarantined : Latched permanently (zeroized)
```

Crucially, `AdaptiveProportionTest::observe` signals `FaultTier::Intermittent` on the **exact sample** where `matches == intermittent_cutoff` (zeroizing the in-flight batch so degraded bytes never enter `EntropyAccumulator`), while transitioning subsequent matches in the same window to `FaultTier::OngoingStuckRun` so a dead source still reaches `permanent_cutoff`.

---

## 4. Multi-Source Framing & `SHA3-512` Conditioning

### 4.1 Injective Framed Absorption

Given up to $k \le 16$ monitored sources $(S_0, \dots, S_{k-1})$, each healthy batch $B_{i,t}$ from source $i$ with ID $I_i$ and kind $K_i \in \lbrace \texttt{0x50}, \texttt{0x4E} \rbrace$ is absorbed into `SHA3-512` as a length-delimited frame:

```math
F_{i,t} = \texttt{0xA5} \mathbin{\Vert} \text{u8}(i) \mathbin{\Vert} K_i \mathbin{\Vert} \text{le32}(\lvert I_i \rvert) \mathbin{\Vert} I_i \mathbin{\Vert} \text{le32}(\lvert B_{i,t} \rvert) \mathbin{\Vert} B_{i,t}
```

followed at finalization by trailer $T = \text{le64}(h_{\text{total}}) \mathbin{\Vert} \text{le64}(N_{\text{frames}}) \mathbin{\Vert} \text{le64}(L_{\text{out}})$ and 1-based counter blocks $j \in \lbrace 1, 2, \dots \rbrace$:

```math
\text{Seed}_j = \text{SHA3-512}\!\left(\text{Prefix} \mathbin{\Vert} F_1 \mathbin{\Vert} \dots \mathbin{\Vert} F_{N} \mathbin{\Vert} T \mathbin{\Vert} \text{le32}(j)\right)
```

Because every variable-length field (`purpose_label`, `source_id`, `raw_bytes`) is preceded by its exact little-endian length, no boundary-shifting ambiguity $(I_1 \mathbin{\Vert} B_1) = (I_1' \mathbin{\Vert} B_1')$ can collide distinct source transcripts.

### 4.2 `+64-Bit` Conditioning Margin & Trust-Splitting Bound

The accumulator targets 384/320 nominal bits for `Xdrbg256` initialization/reseed
and 768/576 for `Xdrbg512`. These totals include a 64-bit accounting allowance.
They do not measure input min-entropy. The leftover hash lemma for a randomly
selected universal hash does not give an unconditional extraction bound for this
fixed counter-mode SHA3-512 construction.

**Conditional input bound**: Suppose a physical transcript retains at least
$h_{\text{phys}}$ bits of min-entropy given both the OS transcript and adversary
information $\mathcal{A}$. For the injectively framed inputs:

```math
H_\infty(X_{\text{OS}} \mathbin{\Vert} X_{\text{phys}} \mid \mathcal{A}) \ge H_\infty(X_{\text{phys}} \mid X_{\text{OS}}, \mathcal{A}) \ge h_{\text{phys}}
```

This inequality concerns the framed input, not the conditioned output. No sufficient
value of $h_{\text{phys}}$ has been established. `strict_hybrid` counts contributors,
not physical bits. The [S4 assessment](./ENTROPY_ASSESSMENT_S4_REPORT.md) treats
full-strength compromised-OS resistance as unverified. Output divergence is not a proof.

---

## 5. Protected memory and context changes

`SecurePageBox<T>` places `VaultedDrbg<D>` inside a dedicated OS page wrapped in:

```text
+-------------------------------------------------------------------+
| PageSlot<T> (#[repr(C)], page-aligned mmap / VirtualAlloc)        |
| +-------------------------------+-------------------------------+ |
| | canary: u64 (volatile)        | payload: MaybeUninit<T>       | |
| | 0x434C_4154_4852_3821         | VaultedDrbg {                 | |
| | ("CLATHR8!")                  |   drbg: Xdrbg256 / Xdrbg512,  | |
| | Zeroed by MADV_WIPEONFORK     |   context_token: [u8; 24],    | |
| | before payload is ever read   |   last_seed_epoch_secs        | |
| +-------------------------------+-------------------------------+ |
+-------------------------------------------------------------------+
```

1. **Zero-UB Kernel Wipe Handling**: On Linux, `madvise(..., MADV_WIPEONFORK)` replaces child pages with zero pages upon `fork()`. Because `payload` is typed as `MaybeUninit<T>` and gated behind `ptr::read_volatile(&slot.canary) == LIVE_CANARY`, Rust never materializes an invalid reference `&T` to zeroed memory.
2. **24-Byte Execution Context Token**:

   ```math
   \text{Token}_{24} = \underbrace{\text{le32}(\text{PID})}_{4\text{ B}} \mathbin{\Vert} \underbrace{\text{le32/64}(\text{ForkEpoch or ProcessCreateTime})}_{4\text{–}8\text{ B}} \mathbin{\Vert} \underbrace{\text{volatile}\_\text{read}(\texttt{/dev/vmgenid})}_{16\text{ B (Linux)}}
   ```

   A wiped canary or changed context token triggers a fresh initialization attempt.
   VM restores without a changed signal may go undetected. Fork before starting
   worker threads; after a multithreaded fork, exec before calling Clathrate.
   See the [S5 lifecycle limits](./IMPLEMENTATION_ASSURANCE_S5_REPORT.md).

---

## 6. Exact Unbiased Integer & Dyadic Floating-Point Sampling

### 6.1 Exact Unbiasedness Proof for Lemire's Bounded Integer Algorithm

Given a uniform $w\text{-bit}$ word $X \sim \text{Uniform}(\lbrace 0, 1, \dots, 2^w - 1 \rbrace)$ ($w \in \lbrace 32, 64 \rbrace$) and target bound $s \in \lbrace 2, \dots, 2^w - 1 \rbrace$, write Euclidean division of $2^w$ by $s$:

```math
2^w = q \cdot s + t, \qquad 0 \le t = 2^w \bmod s = (-s) \bmod s < s
```

Compute the $2w\text{-bit}$ product $M = X \cdot s$, high word $H = \lfloor M / 2^w \rfloor \in \lbrace 0, \dots, s - 1 \rbrace$, and low word $L = M \bmod 2^w \in \lbrace 0, \dots, 2^w - 1 \rbrace$, rejecting samples with $L < t$.

**Theorem (Zero Modulo Bias)**: Conditioning on $L \ge t$, $H$ is **identically uniform** on $\lbrace 0, 1, \dots, s - 1 \rbrace$.

**Proof**: Fix any target output $r \in \lbrace 0, 1, \dots, s - 1 \rbrace$. An input $X$ maps to $H = r$ if and only if:

```math
r \cdot 2^w \le X \cdot s < (r + 1) \cdot 2^w
```

Substituting $2^w = q s + t$:

```math
r q s + r t \le X s < (r + 1) q s + (r + 1) t
```

For each candidate $X$, the remainder is $L = X s - r \cdot 2^w \in \lbrace 0, \dots, 2^w - 1 \rbrace$. Look at the congruent values $L \equiv X s - r t \pmod s$: within $[0, 2^w)$, the values of $L$ generated as $X$ varies form the arithmetic progression $\lbrace L_0, L_0 + s, L_0 + 2s, \dots \rbrace$ with step $s$.
* In $[0, t)$, there is **at most one** multiple-shifted residue, and rejecting $L < t$ restricts $L$ to $[t, 2^w) = [t, t + q s)$, an interval of exact length $q \cdot s$.
* Every half-open sub-interval $[t + k s, t + (k + 1) s)$ for $k \in \lbrace 0, \dots, q - 1 \rbrace$ has length $s$ and contains **unique** solution $X$ with $X s \equiv r t \pmod s$.

Hence **every** $r \in \lbrace 0, \dots, s - 1 \rbrace$ has **exactly $q$** accepted inputs $X$, so:

```math
\Pr[H = r \mid L \ge t] = \frac{q}{q \cdot s} = \frac{1}{s} \qquad \forall r \in \lbrace 0, \dots, s - 1 \rbrace. \quad \blacksquare
```

Furthermore, because $t < s$, the fast-path check $L \ge s$ avoids computing $(-s) \bmod s$ with probability $1 - \frac{s}{2^w}$ (Zero divisions on the hot path!), and expected draws satisfy $\mathbb{E}[N_{\text{draws}}] = \frac{2^w}{2^w - t} < 2$.

### 6.2 Adversarial $\chi^2$ Contrast (`B = 3 * 2^30`)

At $B = 3 \times 2^{30}$ (`0xC000_0000`, $w = 32$), partitioning $[0, B)$ into $3$ equal buckets of width $2^{30}$ over $N = 60{,}000$ draws ($E = 20{,}000$ per bucket):
* **Naive `X % B`**: $\Pr[\text{Bucket } 0] = \frac{2 \cdot 2^{30}}{2^{32}} = \frac{1}{2}$, $\Pr[\text{Bucket } 1] = \Pr[\text{Bucket } 2] = \frac{1}{4}$. Expected $\chi^2$:

  ```math
  \mathbb{E}\!\left[\chi^2_{\text{naive}}\right] = \frac{(30{,}000 - 20{,}000)^2}{20{,}000} + 2 \cdot \frac{(15{,}000 - 20{,}000)^2}{20{,}000} = 5{,}000 + 2{,}500 = 7{,}500
  ```

* **`clathrate` Lemire (`try_uniform_u32`)**: $\Pr[\text{Bucket } i] = \frac{1}{3}$ exactly, so $\chi^2_{\text{Lemire}} \sim \chi^2_{\text{df}=2}$ with $\mathbb{E}[\chi^2] = 2 \ll 18.42$ ($\alpha = 10^{-4}$).

### 6.3 Exact Dyadic IEEE-754 Floating-Point Mapping

For `f64` (`53`-bit significand precision) and `f32` (`24`-bit significand precision), `clathrate-sys` maps uniform words via exact power-of-two scaling:

```math
u_{64} = (X_{64} \gg 11) \cdot 2^{-53} \in \left\lbrace \frac{k}{2^{53}} \;\middle|\; 0 \le k < 2^{53} \right\rbrace \subset [0.0, 1.0)
```

```math
u_{32} = (X_{32} \gg 8) \cdot 2^{-24} \in \left\lbrace \frac{k}{2^{24}} \;\middle|\; 0 \le k < 2^{24} \right\rbrace \subset [0.0, 1.0)
```

Because $0 \le k \le 2^{53} - 1$, every integer $k$ is **exactly representable** in IEEE-754 binary64 without mantissa rounding, and multiplication by $2^{-53}$ subtracts $53$ from the exponent without altering mantissa bits — guaranteeing zero rounding bias and strict upper bound $u_{64} \le 1 - 2^{-53} < 1.0$.

---

## 7. Implementation and test evidence

| Mathematical / Security Claim | Source Location | Executable Verification Test |
| :--- | :--- | :--- |
| FIPS 202 `SHA3-512` & `SHAKE256` sponge correctness | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs) | `fips202_sha3_512_kats`, `fips202_shake256_kats` |
| Selected `leancrypto` vectors for both variants | [`clathrate-core/src/lib.rs`](../clathrate-core/src/lib.rs) | `leancrypto_xdrbg256_kats`, `leancrypto_xdrbg512_kats` |
| Reference `RCT` and `APT` cutoff cases | [`clathrate-core/src/health.rs`](../clathrate-core/src/health.rs) | `sp800_90b_rct_and_apt_reference_cutoffs` |
| Mid-window `APT` immediate rejection & quarantine | [`clathrate-core/src/health.rs`](../clathrate-core/src/health.rs) | `apt_mid_window_fault_immediately_rejects_and_escalates` |
| Stuck / synthetic zero-jitter clock quarantine | [`clathrate-sys/src/sources.rs`](../clathrate-sys/src/sources.rs) | `cpu_jitter_quarantines_synthetic_constant_step_clock` |
| Divergence with a repeated mock OS stream | [`clathrate-sys/tests/proof_suite.rs`](../clathrate-sys/tests/proof_suite.rs) | `mock_os_stream_diverges_with_live_jitter` |
| Quorum loss and three-source failover scenario | [`clathrate-sys/tests/proof_suite.rs`](../clathrate-sys/tests/proof_suite.rs) | `proof_2_live_hardware_degradation_fail_closed_and_failover` |
| Real Unix `fork()` child stream divergence | [`clathrate-sys/src/engine.rs`](../clathrate-sys/src/engine.rs) | `unix_fork_auto_heals_and_diverges_parent_and_child_streams` |
| Sampled $\chi^2$ comparison at `0xC000_0000` | [`clathrate-sys/tests/proof_suite.rs`](../clathrate-sys/tests/proof_suite.rs) | `proof_3_chi_squared_modulo_bias_elimination` |
| Secret-taint branch/index check (`XDRBG` `generate` only; `Sha3_512` conditioner omitted) | [`clathrate-ffi/tests/valgrind_timecop.c`](../clathrate-ffi/tests/valgrind_timecop.c) | `.github/workflows/ci.yml` (`valgrind-timecop` job; Linux CI config, not run on macOS) |
| Fail-closed `abort()` on `liboqs` callback error | [`clathrate-ffi/tests/c_abi_smoke.rs`](../clathrate-ffi/tests/c_abi_smoke.rs) | `c_consumer_compiles_links_and_runs_against_staticlib_and_header` |
