# postquantum.wasm

**The fastest third-party browser implementation in every hash and ML-DSA-87 benchmark below. The whole module fits in 13.28 kB Brotli.**

This is a new library, you need to review and certify it before using it in production.

postquantum.wasm puts hashes, signatures, and key encapsulation into one hand-written SIMD WebAssembly module. The cryptographic core uses unrolled Keccak and preallocated scratch space. It runs on one thread with zero host imports. JavaScript supplies randomness and handles byte buffers.

| Purpose | Algorithms |
| --- | --- |
| Hash and XOF | SHA3-512, SHAKE256, streaming SHAKE128 |
| Signatures | ML-DSA-87, SLH-DSA-SHAKE, XMSS-SHAKE256 |
| Key encapsulation | ML-KEM-1024, HQC-5, Classic McEliece 8192128, FrodoKEM-1344-SHAKE |

## Quick start

Run `npm ci` and `npm run build` with Node.js 22 or later. Run this example from the repository root. In a browser, fetch the same Wasm file and pass its `ArrayBuffer` to the factories.

```js
import { readFile } from "node:fs/promises";
import { instantiateShake256 } from "./src/shake256.mjs";
import { instantiateMlDsa87 } from "./src/ml-dsa-87.mjs";

const wasmBytes = await readFile("./dist/shake256.wasm");
const message = new TextEncoder().encode("hello");
const hashes = await instantiateShake256(wasmBytes);
const digest = hashes.sha3_512(message);

const dsa = await instantiateMlDsa87(wasmBytes);
const { publicKey, secretKey } = dsa.keyGen();
const signature = dsa.sign(message, secretKey);
const valid = dsa.verify(message, signature, publicKey);
```

- **Hashing.** SHA3-512 returns 64 bytes. SHAKE256 supports caller-sized output and bit strings. Streams accept `update()` followed by `read()` for SHAKE or `digest()` for SHA3-512. Both offer caller-buffer methods. Call `destroy()` when finished with a SHAKE stream. [Hash API](src/shake256.mjs)
- **Signatures.** ML-DSA and SLH-DSA support contexts and caller-computed prehashes. XMSS keeps each key's leaf counter in its own instance and erases the seeds on exhaustion or `destroy()`. [ML-DSA](src/ml-dsa-87.mjs) · [SLH-DSA](src/slh-dsa-shake.mjs) · [XMSS](src/xmss-shake256.mjs)
- **KEMs.** Use `instantiateKem(wasmBytes, algorithm)` for `keyGen`, `encapsulate`, and `decapsulate`. ML-KEM and HQC also offer `prepareDecapsulator(secretKey)` for repeated use. Destroy the prepared instance when finished. [KEM API](src/kem.mjs)

## Benchmarks

In Chrome 158, postquantum.wasm hashed 1 MiB with SHAKE256 **1.28× as fast as Noble + AWASM** and generated ML-DSA-87 keys **1.72× as fast as fips-crypto**. Bold table values mark the best third-party result in each comparison.

### Wasm size

| Binary | Raw (kB) | Gzip (kB) | Brotli (kB) |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | **34.15** | 15.10 | 13.28 |
| AWASM Keccak | 49.17 | **13.24** | **8.26** |
| fips-crypto | 259.22 | 69.26 | 51.41 |

### Hash latency

| Implementation | SHA3-512<br>32 B (µs) | SHA3-512<br>1 MiB (ms) | SHAKE256<br>32 B (µs) | SHAKE256<br>1 MiB (ms) |
| --- | ---: | ---: | ---: | ---: |
| **postquantum.wasm** | **0.29** | **2.70** | **0.29** | **1.44** |
| Noble (JS) | 2.65 | 32.16 | 2.77 | 16.98 |
| Noble + AWASM | 0.39 | 3.49 | 0.40 | 1.85 |
| WebPQC (JS) | 3.19 | 27.81 | 3.08 | 15.39 |
| OpenSSL (native) | 1.25 | 2.62 | 1.29 | 1.42 |

### ML-DSA-87 latency (ms)

| Implementation | Key generation | Sign | Verify |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | **0.139** | **0.536** | **0.140** |
| Noble (JS) | 1.354 | 4.568 | 1.385 |
| Noble + AWASM | 0.894 | 5.568 | 1.149 |
| fips-crypto | 0.239 | 0.580 | 0.199 |
| WebPQC (JS) | 0.589 | 1.256 | 0.210 |
| Chrome WebCrypto | 0.084 | 0.181 | 0.064 |
| OpenSSL (native) | 0.179 | 0.677 | 0.172 |

### KEM latency in Node.js (ms)

| Algorithm | Key generation | Encapsulate | Decapsulate |
| --- | ---: | ---: | ---: |
| ML-KEM-1024 | 0.025 | 0.025 | 0.031 |
| HQC-5 | 1.31 | 2.60 | 5.25 |
| FrodoKEM-1344-SHAKE | 4.10 | 4.02 | 4.01 |
| Classic McEliece 8192128 | 413.59 | 0.065 | 12.89 |

Prepared ML-KEM decapsulation takes **about 16 µs** in warmed Node.js runs. Preparing a key builds the cached polynomials and uses 12,352 bytes of Wasm memory for the prepared key.

<details>
<summary>Benchmark setup</summary>

- AMD Ryzen AI 9 HX 370 with the Windows Standard power scheme. Browser runs use headless Chrome 158. Native OpenSSL 3.5.9 and the KEM sample use Node.js 26.14.0.
- Library comparisons report the median of three runs, each measured over five warmed batches. The KEM sample reports the median of five warmed batches.
- Hashes produce 64 bytes. ML-DSA signs 32-byte messages using fresh randomness. WebPQC uses preloaded keys for signing and verification.
- KEMs use fixed test inputs and accepted encapsulation randomness. Decapsulation includes key expansion.
- Binary sizes use gzip level 9 and Brotli quality 11. The AWASM row measures the decoded Keccak core.
- Prepared ML-KEM timings and the postquantum.wasm size row use the current build. The comparison tables report the recorded benchmark build.
- Noble Hashes 2.4.0, Noble PQ 0.7.1, AWASM 0.1.4, fips-crypto 1.0.0, WebPQC hashes 3.0.0, and WebPQC ML-DSA 0.1.0. [Noble](https://github.com/paulmillr/noble-post-quantum) · [AWASM branch](https://github.com/paulmillr/noble-post-quantum/tree/92729683d47031e81489a5d6d7984c68dc7bde46) · [fips-crypto](https://github.com/fzheng/fips-crypto) · [WebPQC](https://github.com/dajiaji/webpqc)

</details>

## Validation

`npm test` checks 5,364 NIST hash vectors and checkpoints, 205 ML-DSA-87 cases, and known answers for the remaining signature and KEM algorithms. `npm start` serves the hash validation page locally. [CAVP](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing) · [ACVP](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files) · [KEM fixtures](tests/kem)

Choose XOF output lengths from public protocol parameters. Use at least 32 bytes from SHAKE128 or 64 bytes from SHAKE256 for their full collision strengths. [FIPS 202](docs/nist/NIST.FIPS.202.pdf)

The adapters keep live Wasm memory private and clear temporary buffers. Rejection sampling and ML-DSA signing retries can vary in runtime. Use the prepared HQC decapsulator for repeated decapsulation with one key to keep seed expansion outside that path. The implementation has no independent side-channel audit. [FIPS 204](docs/nist/NIST.FIPS.204.pdf) · [HQC v5.1](https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf)

### Machine-code audit

`npm run test:codegen` scans all 211 release functions in V8's Liftoff and optimizing tiers on x86-64 and Arm64. Node.js 24 and 26 also check warmed code after feedback-guided inlining. Selected Wasm kernels are checked for secret-dependent branches, selects, and addresses. The x86-64 check also audits unexpected jumps in straight-line helpers.

`npm run test:cranelift` scans the release Wasm compiled by Wasmtime to x86-64 and Arm64 at optimization levels 0 and 2. `npm run test:proofs` verifies ML-KEM division, scalar and SIMD reduction, Q15 twiddles, ML-DSA Montgomery reduction, masked selection, and exact wipe ranges using Lean 4. [Proof and audit scope](docs/codegen-audit.md)

| Wasm build | Baseline (Liftoff) | Optimized (TurboFan/Turboshaft) |
| --- | --- | --- |
| **postquantum.wasm** | **Pass** · All 213 function bodies passed on x86-64. | **Pass** · All 213 function bodies passed on x86-64. |
| AWASM Keccak 0.1.4 | **Pass** · Divides use public block lengths and alignment values. | **Pass** · No hardware divides across the five functions. |
| fips-crypto 1.0.0 | **Warning** · Hardware divides use secret-derived coefficients in ML-KEM-1024 decapsulation. | **Pass** · No hardware divides in the inspected decapsulation function. |

**Native OpenSSL 3.5.5 (Ubuntu amd64).** **Pass** for the packaged build. SHA-3 squeeze divides the public output length by the public block size. The sampled ML-KEM compression and Keccak permutation were divide-free. Separate `-O1` and `-O3` builds remain unmeasured.

For reference builds, **Pass** means the inspected routines showed no secret-dependent division. The Wasm reference builds were inspected on Node.js 26.14.0 x64. These are static checks of emitted code. [Audit scope and reference builds](docs/codegen-audit.md)
