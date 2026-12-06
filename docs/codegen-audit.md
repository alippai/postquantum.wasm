# Cryptographic code generation checks

`npm run test:codegen` checks V8's Liftoff and optimizing tiers on x86-64 and Arm64 and requires a complete listing for every release function. The named Wasm used for inspection must match every standard section of the release binary. CI targets Linux x86-64 (Node.js 22, 24, 26), Windows x86-64, Linux Arm64, and Apple Silicon (Node.js 26). [V8 compilation pipeline](https://v8.dev/docs/wasm-compilation-pipeline)

On Node.js 24 and 26, CI also executes the hash, KEM, and ML-DSA suites against each forced tier. Fresh ML-KEM-768 and ML-KEM-1024 ciphertexts and ML-DSA-87 signatures cross between the release Wasm and OpenSSL in both directions. Separate browser jobs check NIST hash vectors, public API round trips, signatures from OpenSSL, and encapsulation to OpenSSL keys. They run Chrome, Chromium, Firefox, and WebKit on Linux and installed Chrome and Safari on Apple Silicon. [CI matrix](../.github/workflows/tests.yml)

Both ML-KEM ranks use the same WAT arithmetic. Each rank runs all 80 cases in the pinned NIST sample set, covering key generation, encapsulation, decapsulation, and both key checks. Ordinary and prepared decapsulation also check the FIPS 203 fallback against an independently computed SHAKE256 of the rejection seed and altered ciphertext. [NIST ACVP vectors](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) · [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)

## Checks

- Both architectures reject integer divides and floating-point division and square root. The x86-64 scan also rejects gathers, scatters, and repeated string compares and scans. The release Wasm rejects integer division and remainder, memory growth, indirect calls, relaxed SIMD, and host imports.
- Wasm dataflow checks reject secret-dependent branches, `select` conditions, memory addresses, and arguments to callees that require public values. The checker tracks bitwise and SIMD masks through the audited kernels.
- On x86-64, selected straight-line reduction and selection kernels receive an additional branch check on their standalone native bodies. V8 stack and interrupt guards are allowed. Compiled fixtures verify divide detection on both architectures and the unexpected-branch check on x86-64.
- On Node.js 24 and 26, fixed workloads warm ML-KEM and ML-DSA and require the V8 trace to show feedback-guided inlining. The native opcode scan covers the warmed bodies. Call and stack-relative instruction counts are diagnostics. Native secret-flow properties in inlined regions require analysis beyond those counts.

With Wasmtime 48.0.11 installed, `npm run test:cranelift` cross-compiles and disassembles every release function at optimization levels 0 and 2 for x86-64 and Arm64. A compiled division fixture confirms detection on each target. The Wasm dataflow and V8 branch checks cover the selected kernels described above. Algorithm-level rejection loops and hardware timing effects require separate analysis. [Wasmtime CLI](https://docs.wasmtime.dev/cli-options.html) · [Timing side-channel guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/secure-coding/mitigate-timing-side-channel-crypto-implementation.html)

## Release Wasm proofs

With Lean 4 installed through Elan, run `npm run test:proofs`. The toolchain is pinned in [lean-toolchain](../lean-toolchain). The extractor checks the selected instruction shapes and reads constants and fixed wipe calls from the release binary via WABT. It fails on instructions outside the modeled subset.

- The scalar and paired Keccak permutations agree with the FIPS 202 word model for every input state. The checker extracts the scheduled round instructions, the scalar lane complement mask, and the 24 round constants from the release binary. Lean proves each projected round and composes the rounds, including scalar entry and exit conversion. The model follows the same coordinate conventions as SymCrypt's bit-level specification. [Keccak model](../proofs/Keccak.lean) · [SymCrypt specification](https://github.com/microsoft/SymCrypt/blob/c2e575ace0ea4b6b7a4184c1f19b81d1d5b2b5be/SymCRust/lean/Spec/SHA3/Spec.lean) · [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202)

- ML-KEM division and scalar and SIMD reduction return `floor(x / 3329)` and `x mod 3329` for each unsigned input lane `x < 2²⁸`. The extractor checks both SIMD halves and their packing order.
- For canonical ML-KEM coefficients and roots, the rounded Q15 multiply stays below saturation and its signed correction produces the exact residue. The extractor checks the rounded root-table formula and the inverse NTT scaling pair.
- ML-DSA uses unsigned Montgomery twiddles. Lean checks the divisibility, congruence, and bounds of the widened product. The checked forward butterfly grows by at most one modulus per stage, and the final fold and subtraction reduce the resulting range to canonical coefficients.
- The KEM mask selects the expected byte from either candidate at every lane for a validity bit of zero or one. The extracted stores must read both 32-byte candidates.
- The scalar and paired Keccak wipes and the `xmss_destroy` export zero exactly the specified intervals from any initial linear-memory contents. Lean checks each fill is in bounds at the module's minimum memory size.

For streaming SHAKE256, Lean proves equality with a byte-oriented FIPS 202 block specification for every list of input chunks and output lengths. This covers empty calls, padding at 135 and 136 bytes, and repeated reads across rate boundaries. The checker matches the release stream exports, their control flow and copy widths, and the 136-byte fast path. The proof composes the lifted permutation with a hand-modeled sponge. It assumes initialized constants, valid nonoverlapping staging memory, the documented absorb/finalize/read order, and ordinary little-endian Wasm memory semantics. JS, traps, and the separate bit-string API are outside this theorem. [Streaming proof](../proofs/Sponge.lean) · [Binary checker](../scripts/sponge-proof.mjs)

The x86-64 pilot uses V8's standalone optimizing tier. The extractor reads the machine bytes of `select_masked`, verifies the complete instruction listing and fixed stack frame, and passes the register arithmetic to a small Lean decoder. For all 32-bit candidates and a condition of zero or one, Lean proves that EAX contains the selected candidate under V8's Wasm calling convention. The accepted body contains only register arithmetic between the fixed prologue and epilogue. This proof covers the emitted leaf and its return value. [Native decoder](../proofs/NativeSelect.lean) · [Machine-code extraction](../scripts/native-select-proof.mjs)

## Native register and stack observations

On Windows x86-64, Node.js 26.14.0's optimizing tier removed exit assignments that cleared locals in the ML-KEM quotient and Q15 kernels and the ML-DSA pointwise multiply. Liftoff kept extra SIMD zeroing instructions in two probes. Arm64 Cranelift at optimization level 2 removed the assignments in all three. Forcing an observable store preserved the store without clearing the register that held the secret scalar input. Release wipes cover Wasm linear memory. Register contents and native stack copies are controlled by the engine.

The ML-DSA Montgomery helper computes the low product words directly with wrapping SIMD multiplication. Its standalone optimized V8 body had no calls, branches, or stack accesses on x86-64. The Cranelift x86-64 body saved only the public modulus vector across its shuffle call. On Arm64 it saved and restored only the frame pointer and return address.

A faster HQC carryless-multiply prototype passed known-answer and independent polynomial tests. Cranelift spilled secret input vectors to its native stack on both x86-64 and Arm64. The release retains the original leaf and the polynomial regression test.

## Reference observations

| Build inspected | Machine-code observation |
| --- | --- |
| Ubuntu OpenSSL 3.5.5 (`3.5.5-1ubuntu3.8`, amd64 static library) | `scalar_compress` and the Keccak permutation emitted no hardware division. The Keccak round loop branches on a fixed schedule. `ossl_sha3_squeeze` emits a divide for public output length and block size. |
| fips-crypto 1.0.0 browser Wasm, Node.js 26.14.0 x64 | `mlKem1024Decapsulate` contains Wasm remainder and division by 3329 on the recovered coefficient path. Liftoff emitted `idivl` and `divl` in that function. The optimizing tier removed both hardware divisions from that function body. |
| AWASM Keccak 0.1.4, Node.js 26.14.0 x64 | The permutation uses SIMD bitwise instructions. Liftoff emitted hardware divides for public block and alignment arithmetic in the Wasm adapters. The optimizing tier emitted none across the five function bodies. |

[Ubuntu package history](https://ubuntu.com/security/notices/USN-9466-1) · [OpenSSL squeeze source](https://github.com/openssl/openssl/blob/openssl-3.5.5/crypto/sha/sha3.c) · [fips-crypto](https://github.com/fzheng/fips-crypto) · [AWASM Keccak](https://github.com/paulmillr/awasm-noble)
