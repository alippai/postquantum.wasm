# postquantum.wasm

**Fastest among the libraries we tested in Chrome.** It keeps pace with native OpenSSL on 1 MiB hashes and beats it on signing and verification.

The full library fits in **13 kB of Brotli-compressed WebAssembly**. One hand-written module runs in browsers and other Wasm runtimes with SIMD and bulk memory support. The core uses a single thread, preallocated scratch space, and zero host imports.

## Algorithms

| Category | Supported algorithms |
| --- | --- |
| Hashing and extendable output | SHA3-512, SHAKE128 (streaming), SHAKE256. [Hash API](src/shake256.mjs) |
| Digital signatures | [ML-DSA-87](src/ml-dsa-87.mjs), [SLH-DSA-SHAKE](src/slh-dsa-shake.mjs), [XMSS-SHAKE256](src/xmss-shake256.mjs) (stateful) |
| Key encapsulation | ML-KEM-1024, HQC-5, FrodoKEM-1344-SHAKE, Classic McEliece 8192128. [KEM API](src/kem.mjs) |

Stream hashes into reusable buffers, sign messages with a context or prehash, and prepare ML-KEM or HQC keys once for repeated decapsulation.

## Quick start

Open the [browser test bench](https://alippai.github.io/postquantum.wasm/) to measure latency and check correctness on your device. It covers all four KEMs, three hashes, and one parameter set from each signature family. The full NIST hash suite is linked from the dashboard.

Run `npm ci` and `npm start` from the repository root to build and serve the same test bench locally. Open the dashboard and try this in the browser console.

```js
const { instantiateShake256 } = await import("./src/shake256.mjs");
const { createMlDsa87 } = await import("./src/ml-dsa-87.mjs");

const response = await fetch("./dist/shake256.wasm");
const hashes = await instantiateShake256(await response.arrayBuffer());
const message = new TextEncoder().encode("hello");
const digest = hashes.sha3_512(message); // 64 bytes

const dsa = createMlDsa87(hashes);
const { publicKey, secretKey } = dsa.keyGen();
const signature = dsa.sign(message, secretKey);
console.log(dsa.verify(message, signature, publicKey)); // true
```

The Pages workflow builds the release Wasm from source and publishes the test bench on pushes to `main`. For a fork, select **GitHub Actions** as the publishing source in **Settings → Pages**.

## Benchmarks

Timings are medians across seven runs on the same machine. Browser tests used Chrome 158. The comparison tables highlight the lowest latency or smallest binary in each column. [Measurements and setup](docs/benchmarks.json)

### Hash latency

Both hashes return 64 bytes.

| Implementation | SHA3-512<br>32 B (µs) | SHA3-512<br>1 MiB (ms) | SHAKE256<br>32 B (µs) | SHAKE256<br>1 MiB (ms) |
| --- | ---: | ---: | ---: | ---: |
| **postquantum.wasm** | **0.28** | **2.71** | **0.29** | 1.45 |
| Noble (JS) | 2.71 | 32.98 | 2.80 | 17.51 |
| Noble + AWASM | 0.39 | 3.52 | 0.39 | 1.90 |
| WebPQC (JS) | 3.08 | 28.10 | 3.09 | 15.47 |
| OpenSSL (native) | 1.27 | **2.71** | 1.25 | **1.42** |

### ML-DSA-87 latency (ms)

| Implementation | Key generation | Sign | Verify |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | 0.113 | 0.309 | 0.103 |
| Noble (JS) | 1.374 | 4.531 | 1.405 |
| Noble + AWASM | 0.930 | 5.529 | 1.135 |
| fips-crypto | 0.243 | 0.591 | 0.201 |
| WebPQC (JS) | 0.586 | 1.295 | 0.218 |
| Chrome WebCrypto | **0.086** | **0.181** | **0.065** |
| OpenSSL (native) | 0.176 | 0.709 | 0.175 |

### Wasm size (kB)

| Binary | Raw | Gzip | Brotli |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** (full module) | **34** | 15 | 13 |
| AWASM (Keccak core) | 49 | **13** | **8** |
| fips-crypto | 259 | 69 | 51 |

### Key encapsulation latency (ms)

Measured in Node.js with fixed test inputs.

| Algorithm | Key generation | Encapsulate | Decapsulate |
| --- | ---: | ---: | ---: |
| ML-KEM-1024 | 0.024 | 0.027 | 0.032 |
| HQC-5 | 1.29 | 2.58 | 5.29 |
| FrodoKEM-1344-SHAKE | 4.10 | 4.09 | 4.04 |
| Classic McEliece 8192128 | 512.38 | 0.066 | 13.22 |

Preparing an ML-KEM-1024 key cuts median decapsulation time from **32.1 µs to 15.7 µs** per ciphertext. [KEM benchmark](scripts/bench-kem.mjs)

## Verification

- **Test vectors.** Chromium, Firefox, and WebKit pass all **5,364 NIST hash checks**. The signature suites cover 205 ML-DSA-87 and 624 SLH-DSA-SHAKE cases.
- **Interoperability.** OpenSSL and postquantum.wasm verify each other’s ML-DSA-87 signatures and derive the same ML-KEM-1024 shared secrets in both directions. [Interoperability tests](tests/interop/openssl.test.mjs)
- **Formal proofs.** Lean 4 proves that the scalar and paired SIMD Keccak permutations in the release binary match FIPS 202 for every input state. Additional proofs cover selected modular arithmetic, masked selection, and memory wipes. [Proofs and machine-code checks](docs/codegen-audit.md)

<details>
<summary>Machine-code audit results</summary>

All 213 release function bodies passed the baseline and optimized V8 scans on x86-64. For reference libraries, **Pass** means the inspected routines emitted no hardware divide on secret-derived values.

| Wasm build | Baseline (Liftoff) | Optimized (TurboFan/Turboshaft) |
| --- | --- | --- |
| **postquantum.wasm** | **Pass** | **Pass** |
| AWASM Keccak 0.1.4 | **Pass** | **Pass** |
| fips-crypto 1.0.0 | **Warning** · ML-KEM divides secret-derived coefficients | **Pass** |

Native OpenSSL 3.5.5 also passed the division check in the sampled Ubuntu amd64 routines. [Audit methods and reference builds](docs/codegen-audit.md)

</details>

Run `npm test` for the functional suite. [Browser tests, full vector suites, and release checks](.github/workflows/tests.yml)
