# postquantum.wasm

Browser cryptography in **12.69 kB Brotli**. A single, hand-written SIMD Wasm module runs on one thread with zero host imports. JavaScript supplies randomness and handles byte buffers.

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

In this Chrome 158 sample, postquantum.wasm led the third-party libraries tested on both hashes and all three ML-DSA-87 operations.

### Wasm size

| Binary | Raw (kB) | Gzip (kB) | Brotli (kB) |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | 32.91 | 14.54 | 12.69 |
| AWASM Keccak | 49.17 | 13.24 | 8.26 |
| fips-crypto | 259.22 | 69.26 | 51.41 |

### Hash latency

| Implementation | SHA3-512<br>32 B (µs) | SHA3-512<br>1 MiB (ms) | SHAKE256<br>32 B (µs) | SHAKE256<br>1 MiB (ms) |
| --- | ---: | ---: | ---: | ---: |
| **postquantum.wasm** | 0.87 | 7.36 | 1.02 | 3.95 |
| Noble (JS) | 7.27 | 85.75 | 7.49 | 46.05 |
| Noble + AWASM | 1.00 | 9.11 | 1.06 | 4.79 |
| WebPQC (JS) | 8.37 | 74.96 | 8.11 | 40.31 |
| OpenSSL (native) | 2.85 | 7.02 | 3.17 | 3.68 |

### ML-DSA-87 latency (ms)

| Implementation | Key generation | Sign | Verify |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | 0.361 | 1.478 | 0.380 |
| Noble (JS) | 3.571 | 11.885 | 3.764 |
| Noble + AWASM | 2.309 | 14.639 | 3.166 |
| fips-crypto | 0.627 | 1.580 | 0.526 |
| WebPQC (JS) | 1.476 | 3.170 | 0.544 |
| Chrome WebCrypto | 0.228 | 0.484 | 0.166 |
| OpenSSL (native) | 0.466 | 1.830 | 0.488 |

### KEM latency in Node.js (ms)

| Algorithm | Key generation | Encapsulate | Decapsulate |
| --- | ---: | ---: | ---: |
| ML-KEM-1024 | 0.070 | 0.070 | 0.090 |
| HQC-5 | 3.60 | 7.01 | 13.93 |
| FrodoKEM-1344-SHAKE | 11.88 | 11.30 | 10.91 |
| Classic McEliece 8192128 | 1,105.30 | 0.175 | 33.97 |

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
