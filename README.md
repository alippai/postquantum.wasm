# postquantum.wasm

Single-threaded post-quantum cryptography and SHA-3 for browsers. The 26.9 kB Wasm module combines hand-written WAT, SIMD, bulk memory operations, and a shared Keccak permutation with zero host imports. JavaScript supplies entropy, validates arguments, and moves bytes across the Wasm boundary.

## Build and validate

```sh
npm ci
npm test
npm start
```

Use Node.js 22 or later. `npm test` builds the module and runs the test suite. `npm start` serves the SHAKE256 and SHA3-512 validation page on loopback.

## SHA3-512 and SHAKE

```js
import { instantiateShake256 } from "./src/shake256.mjs";

const hashes = await instantiateShake256(wasmBytes);
const digest = hashes.sha3_512(message);     // 64 bytes
const xof = hashes.createShake256Stream();
try {
  xof.update(firstChunk);
  xof.update(secondChunk);
  xof.readInto(new Uint8Array(64));
} finally {
  xof.destroy();
}
```

`sha3_512Into` fills a 64-byte destination. `shake256(input, outputBytes)` takes an explicit output length and `shake256Into` takes it from the destination. The `shake256Bits` and `shake256BitsInto` methods pack the first bit into the low bit of the first byte. Input can be a `Uint8Array` or `ArrayBuffer`. Supply `maxInputBytes` and `maxOutputBytes` together to reserve one-shot Wasm memory at initialization.

`createShake128Stream` and `createShake256Stream` absorb bytes with `update` and squeeze successive output with `read` or `readInto`. The first squeeze finalizes absorption, and an explicit `finalize()` is also available. Each stream reserves its staging buffer at creation, using 16 KiB by default. `createSha3_512Stream` supplies a single `digest()` or `digestInto()` and clears its state after producing the digest.

Choose the total XOF output length from public protocol parameters. For the full FIPS 202 collision strengths, use at least 32 bytes for SHAKE128 and 64 bytes for SHAKE256. Applications that compare secret-derived values should check the full agreed length without stopping at the first differing byte. Individual squeeze calls can split that output into any number of bytes. [FIPS 202](docs/nist/NIST.FIPS.202.pdf) · [October 2026 streaming interface draft](https://csrc.nist.gov/pubs/sp/800/185/r1/ipd)

## Signatures and KEMs

```js
import { instantiateMlDsa87 } from "./src/ml-dsa-87.mjs";
import { instantiateKem } from "./src/kem.mjs";

const dsa = await instantiateMlDsa87(wasmBytes, { maxMessageBytes: 65536 });
const { publicKey, secretKey } = dsa.keyGen();
const signature = dsa.sign(message, secretKey);
const valid = dsa.verify(message, signature, publicKey);

const kem = await instantiateKem(wasmBytes, "ML-KEM-1024");
const keys = kem.keyGen();
const { ciphertext, sharedSecret } = kem.encapsulate(keys.publicKey);
const recovered = kem.decapsulate(ciphertext, keys.secretKey);
```

ML-DSA-87 uses 2,592-byte public keys, 4,896-byte expanded secret keys, and 4,627-byte signatures. It supports hedged signing by default, deterministic signing with `{ deterministic: true }`, and contexts of up to 255 bytes. `signPrehashed` and `verifyPrehashed` take caller-computed digests. Use SHA3-512, SHA-512, or 64 bytes of SHAKE256 to preserve category 5 prehash strength. [FIPS 204](docs/nist/NIST.FIPS.204.pdf)

ML-DSA keeps polynomial work in fixed Wasm scratch and clears it after use. Reserving `maxMessageBytes` also fixes I/O memory at initialization. Signing checks all coefficients before deciding whether to retry. FIPS 204 sampling and signing retries still vary in runtime. The signing limit is 821 trials per the July 2026 errata. The implementation has no independent side-channel audit. [NIST FIPS 204 and errata](https://csrc.nist.gov/pubs/fips/204/final)

The other signature APIs cover all six [SLH-DSA-SHAKE](src/slh-dsa-shake.mjs) sets and the six single-tree [XMSS-SHAKE256](src/xmss-shake256.mjs) sets. XMSS signers retain the tree and leaf counter in a private instance. The [KEM adapter](src/kem.mjs) also supports HQC-5 (HQC-256), Classic McEliece 8192128, and FrodoKEM-1344-SHAKE. ML-KEM and HQC can prepare a private decapsulator for reuse.

## Benchmarks

In Chrome, postquantum.wasm led the portable libraries tested in SHA3-512 latency and ML-DSA-87 key generation and verification. It also had the smallest measured raw Wasm payload.

### Wasm payload size

Sizes are in kB. The AWASM entry covers its decoded Keccak binary.

| Wasm payload | Raw | Gzip | Brotli |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | 26.88 | 13.60 | 11.94 |
| AWASM Keccak | 49.17 | 13.24 | 8.26 |
| fips-crypto | 259.22 | 69.26 | 51.41 |

### Hash latency

Both functions produce 64 bytes in this benchmark.

| Implementation | SHA3-512<br>32 B (µs) | SHA3-512<br>1 MiB (ms) | SHAKE256<br>32 B (µs) | SHAKE256<br>1 MiB (ms) |
| --- | ---: | ---: | ---: | ---: |
| **postquantum.wasm** | 0.93 | 8.84 | 0.91 | 5.24 |
| Noble (JS) | 7.50 | 86.86 | 7.57 | 45.85 |
| Noble + AWASM | 1.00 | 9.09 | 1.04 | 4.85 |
| WebPQC (JS) | 8.47 | 73.30 | 8.39 | 42.66 |
| OpenSSL (native) | 2.83 | 7.04 | 3.16 | 3.70 |

### ML-DSA-87 latency

Times are in milliseconds per operation, with 32-byte messages and fresh signing randomness.

| Implementation | Key generation | Sign | Verify |
| --- | ---: | ---: | ---: |
| **postquantum.wasm** | 0.404 | 1.714 | 0.447 |
| Noble (JS) | 3.631 | 11.946 | 3.819 |
| Noble + AWASM | 2.390 | 14.603 | 3.026 |
| fips-crypto | 0.646 | 1.455 | 0.518 |
| WebPQC (JS, preloaded keys) | 1.525 | 3.280 | 0.576 |
| Chrome WebCrypto (built-in) | 0.215 | 0.468 | 0.168 |
| OpenSSL (native) | 0.459 | 1.856 | 0.458 |

<details>
<summary>Benchmark setup and versions</summary>

- Timings are medians of five warmed batches on an AMD Ryzen AI 9 HX 370. The browser runs used headless Chrome 158. The native baseline used OpenSSL 3.5.9 via Node.js 26.14.0.
- Wasm compression used gzip level 9 and Brotli quality 11.
- The Noble JS entries use Noble Hashes 2.4.0 and Noble PQ 0.7.1. The AWASM entry uses the pinned Noble branch with AWASM 0.1.4. [Noble](https://github.com/paulmillr/noble-post-quantum) · [AWASM branch](https://github.com/paulmillr/noble-post-quantum/tree/92729683d47031e81489a5d6d7984c68dc7bde46)
- The other library entries use fips-crypto 1.0.0, WebPQC hashes from `@webpqc/mlkem` 3.0.0, and `@webpqc/mldsa` 0.1.0. [fips-crypto](https://github.com/fzheng/fips-crypto) · [WebPQC](https://github.com/dajiaji/webpqc)

</details>

## Test vectors

- SHAKE256 and SHA3-512 use 5,364 NIST CAVP vectors and Monte Carlo checkpoints. [CAVP downloads](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)
- ML-DSA-87 covers all 205 pinned ACVP cases, including pure, prehashed, and internal modes. ML-KEM-1024 and SLH-DSA-SHAKE use the same upstream revision. [Pinned NIST ACVP samples](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files)
- XMSS uses reference-generated single-tree fixtures. The KEM team vectors cover HQC v5.1, Classic McEliece Round 4, and salted FrodoKEM. [XMSS](https://github.com/post-quantum-cryptography/KAT/tree/f238e347b1323344208eb316df9993c923334817/XMSS) · [HQC](https://gitlab.com/pqc-hqc/hqc/-/tree/bd3ed177e883aa04ba2db6b029599d662f88ca6f/kats/ref/hqc-5) · [Classic McEliece](https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz) · [FrodoKEM](https://github.com/microsoft/PQCrypto-LWEKE/blob/a2f9dec8917ccc3464b3378d46b140fa7353320d/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp)
