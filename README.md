# postquantum.wasm

Browser cryptography in a single, hand-written SIMD Wasm module. It runs on one thread with zero host imports. JavaScript supplies randomness and handles byte buffers.

| Purpose | Algorithms |
| --- | --- |
| Hash and XOF | SHA3-512, SHAKE128, SHAKE256 |
| Signatures | ML-DSA-87, SLH-DSA-SHAKE, XMSS-SHAKE256 |
| Key encapsulation | ML-KEM-1024, HQC-5, Classic McEliece 8192128, FrodoKEM-1344-SHAKE |

## Use

Run `npm ci` and `npm run build` with Node.js 22 or later. Load `dist/shake256.wasm` as an `ArrayBuffer` or `Uint8Array`. The factories initialize the module and return synchronous APIs.

```js
import { instantiateShake256 } from "./src/shake256.mjs";
import { instantiateMlDsa87 } from "./src/ml-dsa-87.mjs";

const hashes = await instantiateShake256(wasmBytes);
const digest = hashes.sha3_512(message);

const dsa = await instantiateMlDsa87(wasmBytes);
const { publicKey, secretKey } = dsa.keyGen();
const signature = dsa.sign(message, secretKey);
const valid = dsa.verify(message, signature, publicKey);
```

- **Hashing.** SHA3-512 returns 64 bytes. SHAKE256 supports caller-sized output and bit strings. The stream factories expose `update`, followed by `read` or `readInto` for SHAKE and `digest` or `digestInto` for SHA3-512. Call `destroy()` when finished with a SHAKE stream. [Hash API](src/shake256.mjs)
- **Signatures.** ML-DSA and SLH-DSA support contexts and caller-computed prehashes. XMSS keeps each key's leaf counter in its own instance and erases the seeds on exhaustion or `destroy()`. [ML-DSA](src/ml-dsa-87.mjs) · [SLH-DSA](src/slh-dsa-shake.mjs) · [XMSS](src/xmss-shake256.mjs)
- **KEMs.** Use `instantiateKem(wasmBytes, algorithm)` for `keyGen`, `encapsulate`, and `decapsulate`. ML-KEM and HQC also offer `prepareDecapsulator(secretKey)` for repeated use. Destroy the prepared instance when finished. [KEM API](src/kem.mjs)

## Benchmarks

The full module is **28.43 kB raw** and **12.58 kB Brotli**. In the Chrome sample it led the portable libraries tested on ML-DSA-87 key generation, signing, and verification.

### Wasm payload size (kB)

| Binary | Raw | Gzip | Brotli |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | 28.43 | 14.34 | 12.58 |
| AWASM Keccak | 49.17 | 13.24 | 8.26 |
| fips-crypto | 259.22 | 69.26 | 51.41 |

### Hash latency

| Implementation | SHA3-512<br>32 B (µs) | SHA3-512<br>1 MiB (ms) | SHAKE256<br>32 B (µs) | SHAKE256<br>1 MiB (ms) |
| --- | ---: | ---: | ---: | ---: |
| **postquantum.wasm** | 0.83 | 9.21 | 0.89 | 4.98 |
| Noble (JS) | 7.90 | 119.57 | 11.05 | 61.75 |
| Noble + AWASM | 1.04 | 9.04 | 1.02 | 4.88 |
| WebPQC (JS) | 8.32 | 76.39 | 8.27 | 40.22 |
| OpenSSL (native) | 2.97 | 7.10 | 3.20 | 3.87 |

### ML-DSA-87 latency (ms)

| Implementation | Key generation | Sign | Verify |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | 0.494 | 1.505 | 0.457 |
| Noble (JS) | 4.893 | 11.610 | 3.916 |
| Noble + AWASM | 2.384 | 13.878 | 3.026 |
| fips-crypto | 0.614 | 1.586 | 0.507 |
| WebPQC (JS, preloaded keys) | 1.459 | 3.384 | 0.548 |
| Chrome WebCrypto | 0.241 | 0.459 | 0.170 |
| OpenSSL (native) | 0.470 | 1.889 | 0.446 |

### KEM latency in Node.js (ms)

| Algorithm | Key generation | Encapsulate | Decapsulate |
| --- | ---: | ---: | ---: |
| ML-KEM-1024 | 0.069 | 0.077 | 0.092 |
| HQC-5 | 3.42 | 6.82 | 13.99 |
| FrodoKEM-1344-SHAKE | 11.50 | 11.37 | 11.22 |
| Classic McEliece 8192128 | — | 0.164 | 34.19 |

<details>
<summary>Benchmark setup</summary>

- Medians of warmed batches on an AMD Ryzen AI 9 HX 370. Browser runs use headless Chrome 158. Native OpenSSL 3.5.9 and the KEM sample use Node.js 26.14.0.
- Hashes produce 64 bytes. ML-DSA signs 32-byte messages using fresh randomness. KEM decapsulation includes key expansion.
- Binary sizes use gzip level 9 and Brotli quality 11. AWASM size covers its decoded Keccak binary.
- Noble Hashes 2.4.0, Noble PQ 0.7.1, AWASM 0.1.4, fips-crypto 1.0.0, WebPQC hashes 3.0.0, and WebPQC ML-DSA 0.1.0. [Noble](https://github.com/paulmillr/noble-post-quantum) · [AWASM branch](https://github.com/paulmillr/noble-post-quantum/tree/92729683d47031e81489a5d6d7984c68dc7bde46) · [fips-crypto](https://github.com/fzheng/fips-crypto) · [WebPQC](https://github.com/dajiaji/webpqc)

</details>

## Validation and security

`npm test` checks 5,364 NIST hash vectors and checkpoints, all 205 pinned ML-DSA-87 cases, and ML-KEM, SLH-DSA, XMSS, HQC, McEliece, and FrodoKEM fixtures. `npm start` serves the hash validation page locally. [CAVP](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing) · [ACVP](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files) · [XMSS fixtures](https://github.com/post-quantum-cryptography/KAT/tree/f238e347b1323344208eb316df9993c923334817/XMSS) · [KEM fixtures](tests/kem)

Choose XOF output lengths from public protocol parameters. Use at least 32 bytes from SHAKE128 or 64 bytes from SHAKE256 for their full collision strengths. [FIPS 202](docs/nist/NIST.FIPS.202.pdf)

The adapters keep live Wasm memory private and clear temporary buffers. Rejection sampling and ML-DSA signing retries can vary in runtime. Use the prepared HQC decapsulator for repeated decapsulation with one key to keep seed expansion outside that path. The implementation has no independent side-channel audit. [FIPS 204](docs/nist/NIST.FIPS.204.pdf) · [HQC v5.1](https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf)
