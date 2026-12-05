# postquantum.wasm

**The fastest third-party browser implementation in every hash and ML-DSA-87 benchmark below. The whole module fits in 12.89 kB Brotli.**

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

In Chrome 158, postquantum.wasm hashed 1 MiB with SHAKE256 **1.65× as fast as Noble + AWASM** and generated ML-DSA-87 keys **2.13× as fast as fips-crypto**. Bold table values mark the best third-party result in each comparison.

### Wasm size

| Binary | Raw (kB) | Gzip (kB) | Brotli (kB) |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | **33.00** | 14.64 | 12.89 |
| AWASM Keccak | 49.17 | **13.24** | **8.26** |
| fips-crypto | 259.22 | 69.26 | 51.41 |

### Hash latency

| Implementation | SHA3-512<br>32 B (µs) | SHA3-512<br>1 MiB (ms) | SHAKE256<br>32 B (µs) | SHAKE256<br>1 MiB (ms) |
| --- | ---: | ---: | ---: | ---: |
| **postquantum.wasm** | **0.81** | **7.41** | **0.81** | **3.67** |
| Noble (JS) | 7.33 | 114.40 | 10.47 | 63.86 |
| Noble + AWASM | 1.59 | 11.31 | 1.39 | 6.04 |
| WebPQC (JS) | 17.10 | 158.91 | 14.55 | 89.88 |
| OpenSSL (native) | 4.31 | 7.42 | 3.73 | 4.90 |

### ML-DSA-87 latency (ms)

| Implementation | Key generation | Sign | Verify |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | **0.353** | **1.453** | **0.365** |
| Noble (JS) | 4.846 | 14.420 | 4.876 |
| Noble + AWASM | 2.911 | 17.682 | 3.776 |
| fips-crypto | 0.751 | 1.745 | 0.544 |
| WebPQC (JS) | 1.916 | 4.429 | 0.715 |
| Chrome WebCrypto | 0.225 | 0.527 | 0.171 |
| OpenSSL (native) | 0.570 | 2.682 | 0.571 |

### KEM latency in Node.js (ms)

| Algorithm | Key generation | Encapsulate | Decapsulate |
| --- | ---: | ---: | ---: |
| ML-KEM-1024 | 0.064 | 0.069 | 0.087 |
| HQC-5 | 3.34 | 7.10 | 14.37 |
| FrodoKEM-1344-SHAKE | 11.81 | 11.22 | 11.29 |
| Classic McEliece 8192128 | 1,112.65 | 0.175 | 33.75 |

<details>
<summary>Benchmark setup</summary>

- Medians of five warmed batches on an AMD Ryzen AI 9 HX 370. Browser runs use headless Chrome 158. Native OpenSSL 3.5.9 and the KEM sample use Node.js 26.14.0.
- Hashes produce 64 bytes. ML-DSA signs 32-byte messages using fresh randomness. WebPQC uses preloaded keys for signing and verification.
- KEMs use fixed test inputs and accepted encapsulation randomness. Decapsulation includes key expansion.
- Binary sizes use gzip level 9 and Brotli quality 11. The AWASM row measures the decoded Keccak core.
- Noble Hashes 2.4.0, Noble PQ 0.7.1, AWASM 0.1.4, fips-crypto 1.0.0, WebPQC hashes 3.0.0, and WebPQC ML-DSA 0.1.0. [Noble](https://github.com/paulmillr/noble-post-quantum) · [AWASM branch](https://github.com/paulmillr/noble-post-quantum/tree/92729683d47031e81489a5d6d7984c68dc7bde46) · [fips-crypto](https://github.com/fzheng/fips-crypto) · [WebPQC](https://github.com/dajiaji/webpqc)

</details>

## Validation

`npm test` checks 5,364 NIST hash vectors and checkpoints, 205 ML-DSA-87 cases, and known answers for the remaining signature and KEM algorithms. `npm start` serves the hash validation page locally. [CAVP](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing) · [ACVP](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files) · [KEM fixtures](tests/kem)

Choose XOF output lengths from public protocol parameters. Use at least 32 bytes from SHAKE128 or 64 bytes from SHAKE256 for their full collision strengths. [FIPS 202](docs/nist/NIST.FIPS.202.pdf)

The adapters keep live Wasm memory private and clear temporary buffers. Rejection sampling and ML-DSA signing retries can vary in runtime. Use the prepared HQC decapsulator for repeated decapsulation with one key to keep seed expansion outside that path. The implementation has no independent side-channel audit. [FIPS 204](docs/nist/NIST.FIPS.204.pdf) · [HQC v5.1](https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf)
