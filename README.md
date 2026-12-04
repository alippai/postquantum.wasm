# postquantum.wasm

SHAKE256, SLH-DSA-SHAKE, XMSS-SHAKE256, ML-KEM-1024, HQC-5, Classic McEliece 8192128, and FrodoKEM-1344-SHAKE are implemented in hand-written WebAssembly text. They share the NIST FIPS 202 Keccak permutation. The JavaScript adapters handle argument validation, host randomness, memory sizing, and copying data across the Wasm boundary.

## Run the tests

Use Node.js 22 or newer with npm.

```sh
npm ci
npm run build
npm test
npm start
```

`npm test` and `npm start` each rebuild the module. `npm start` serves the [SHAKE256 test page](http://127.0.0.1:8080/) on loopback. The page starts a run on load and shows the first failure in each suite. Both runners check 4,891 SHAKE256 known-answer cases and 200 Monte Carlo checkpoints. `npm test` also checks the JavaScript APIs and the signature and KEM fixtures. Failures produce a nonzero exit code.

## One-shot interface

`instantiateShake256(wasmBytes)` takes the compiled module as an `ArrayBuffer` or typed array. The returned methods are synchronous and accept a `Uint8Array` view or an `ArrayBuffer` as input.

| Method | Result |
| --- | --- |
| `shake256(input, outputBytes)` | Returns a new `Uint8Array` of `outputBytes` bytes. |
| `shake256Bits(input, inputBits, outputBits)` | Reads the specified leading input bits and returns the requested output bits in a new `Uint8Array`. |
| `shake256Into(input, output)` | Fills and returns the supplied `Uint8Array`. Its byte length selects the output length. |
| `shake256BitsInto(input, inputBits, output, outputBits)` | Reads the specified leading input bits and writes `ceil(outputBits / 8)` bytes into the supplied `Uint8Array`. Returns that view and preserves any remaining bytes. |

The bit interface packs the first bit at the least significant bit of the first byte. It ignores unused high bits in the final input byte and clears unused high bits in the final output byte. Zero is a valid length for input or output. The adapter returns an empty result or the original destination immediately for zero-length output after validating the arguments.

The [JavaScript adapter](src/shake256.mjs) stages the input in Wasm memory and copies the result into the destination. The `Into` methods let callers reuse result storage across calls. The adapter stages the whole input before writing to the destination, so JavaScript views can overlap.

### Reserve memory at initialization

```js
const api = await instantiateShake256(wasmBytes, {
  maxInputBytes: 4096,
  maxOutputBytes: 64,
});
const digest = new Uint8Array(64);
api.shake256Into(message, digest);
```

Supply both limits to reserve Wasm memory at initialization and prevent growth during calls. Calls that exceed either limit throw `RangeError`. These limits count bytes consumed and produced, including the final partial byte of a bit string. Omit both limits to grow memory on demand.

The [WAT module](src/shake256.wat) exports `memory`, the immutable `io_base` global, and `shake256(inputPtr, inputBits, outputPtr, outputBits) -> i32`. The four arguments are unsigned `i32` values. Raw callers provide in-bounds, non-overlapping buffers of `ceil(bits / 8)` bytes at or above `io_base`. Status `0` signals success.

## WAT implementation

- FIPS 202 §3 defines `KECCAK-p[1600, 24]` over 25 little-endian `i64` lanes in `x + 5y` order. The permutation keeps its lanes in Wasm locals for a fixed 24-round loop and unrolls the lane operations within each round. The two-state permutation packs the corresponding lane of each independent state into one `v128`.
- The sponge uses a rate of 1,088 bits (136 bytes) and a 512-bit capacity. A full input block uses eight 16-byte XORs and one 8-byte XOR. The final block combines the `1111` suffix with `pad10*1` and handles padding that spills into a second block. Squeezing uses `memory.copy` for the requested bytes and masks the last byte for bit output.
- The first 1,024 bytes are reserved. Each call initializes the state, permutation scratch, and final input block with one `memory.fill`. The build uses core SIMD and bulk memory with threads disabled.
- The build assembles the WAT sources into one module with zero host imports. SLH-DSA hashes pairs of WOTS+ chains with the two-state permutation. XMSS pairs the address PRFs for the key and first mask. WOTS+ uses 15 hash steps with masked selection of chain values. Signature root comparisons use SIMD for complete vector-width blocks.
- Signature operations initialize their fixed scratch region with `memory.fill` and stage bytes with `memory.copy`. The adapter reserves the I/O arena before each call and asks Wasm to clear scratch and staged data afterward. Each XMSS signer has a private instance that retains its tree, seed material, and leaf counter across calls.

## Key encapsulation

```js
import { instantiateKem } from "./src/kem.mjs";

const kem = await instantiateKem(wasmBytes, "ML-KEM-1024");
const { publicKey, secretKey } = kem.keyGen();
const { ciphertext, sharedSecret } = kem.encapsulate(publicKey);
const recovered = kem.decapsulate(ciphertext, secretKey);
```

`createKem(shake, algorithm)` reuses the compiled module from an existing SHAKE256 adapter. Both factories give each KEM private Wasm memory sized for its largest operation at initialization. Inputs and outputs are `Uint8Array` values. The synchronous calls return copies and clear the staged data and scratch space in Wasm. The adapter exposes `publicKeyBytes`, `secretKeyBytes`, `ciphertextBytes`, and `sharedSecretBytes`.

| Algorithm argument | Public key bytes | Secret key bytes | Ciphertext bytes | Shared secret bytes |
| --- | ---: | ---: | ---: | ---: |
| `ML-KEM-1024` | 1,568 | 3,168 | 1,568 | 32 |
| `HQC-5` or `HQC-256` | 7,237 | 32 | 14,421 | 32 |
| `Classic-McEliece-8192128` | 1,357,824 | 14,120 | 208 | 32 |
| `FrodoKEM-1344-SHAKE` | 21,520 | 43,088 | 21,696 | 32 |

Decapsulation uses each scheme's implicit rejection rule for a ciphertext of the expected length that fails verification. ML-KEM also checks its encapsulation key encoding and the hash embedded in its decapsulation key. A failed key check or incorrect input length throws `RangeError`.

ML-KEM and HQC also expose `prepareDecapsulator(secretKey)` for repeated decapsulation with the same key. It checks the ML-KEM key or expands the HQC seed once in a private Wasm instance. Call `destroy()` to erase the prepared key when finished.

```js
const decapsulator = kem.prepareDecapsulator(secretKey);
try {
  const recovered = decapsulator.decapsulate(ciphertext);
  // Use recovered as the shared secret.
} finally {
  decapsulator.destroy();
}
```

The WAT sources use direct calls to the shared Keccak permutation for SHAKE128, SHAKE256, SHA3-256, and SHA3-512. FrodoKEM expands two public matrix rows at a time with the two-state SHAKE128 permutation. ML-KEM uses eight-lane SIMD butterflies for NTT groups that span at least eight coefficients per side. The module uses bulk memory for scratch initialization, staging, and clearing, with single-threaded execution and zero imports.

Secret-dependent rejection sampling occurs during HQC key generation and seed expansion. The one-shot `decapsulate(ciphertext, secretKey)` API expands the compressed HQC key on every call. Classic McEliece uses masked pivot scans and fixed sorting networks for Beneš routing, with retries for rejected key candidates or error samples. These implementations have not undergone a side-channel audit. [HQC v5.1](https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf) · [Beneš control-bit formulas](https://cr.yp.to/papers/controlbits-20200923.pdf)

### KEM specifications and fixtures

- **ML-KEM-1024** implements FIPS 203. The compressed fixture pairs the prompts and expected results for all 80 ML-KEM-1024 cases from the NIST ACVP samples, matched by `tgId` and `tcId`. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [Pinned ACVP samples](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files)
- **HQC-5** uses v5.1 with the compressed 32-byte decapsulation key. The fixture uses records 0–4 from `kats/ref/hqc-5/PQCkemKAT_32.rsp`. [HQC v5.1 specification](https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf) · [HQC v5.1.0 source and vectors](https://gitlab.com/pqc-hqc/hqc/-/tree/bd3ed177e883aa04ba2db6b029599d662f88ca6f/kats/ref/hqc-5)
- **Classic McEliece 8192128** uses the systematic, non-`f`, non-`pc` parameter set. The fixture uses all ten records from `KAT/kem/mceliece8192128/kat_kem.rsp`. [Classic McEliece specification](https://classic.mceliece.org/spec.html) · [Round 4 vectors](https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz)
- **FrodoKEM-1344-SHAKE** uses the salted FrodoKEM format and expands the public matrix with SHAKE128. The fixture uses records 0–4 from `FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp`. [FrodoKEM specification](https://datatracker.ietf.org/doc/html/draft-longa-cfrg-frodokem-03) · [Pinned FrodoKEM vectors](https://github.com/microsoft/PQCrypto-LWEKE/blob/a2f9dec8917ccc3464b3378d46b140fa7353320d/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp)

`tests/kem/team-kats.json` stores the upstream DRBG seeds, the draws consumed by each operation, SHA-256 digests of the original wire outputs, and the complete shared secrets. The test runner verifies rejected Classic McEliece draws, valid decapsulation, and the exact fallback secret after ciphertext corruption.

## Signature specifications and test vectors

### Signature API

```js
import { instantiateSlhDsaShake } from "./src/slh-dsa-shake.mjs";
import { instantiateXmssShake256 } from "./src/xmss-shake256.mjs";

const slh = await instantiateSlhDsaShake(wasmBytes, "SLH-DSA-SHAKE-128f");
const keys = slh.keyGen();
const signature = slh.sign(message, keys.secretKey);
console.log(slh.verify(message, signature, keys.publicKey));

const xmss = await instantiateXmssShake256(wasmBytes, "XMSS-SHAKE256_10_192");
const signer = xmss.keyGen();
const xmssSignature = signer.sign(message);
console.log(xmss.verify(message, xmssSignature, signer.publicKey));
```

Both modules take `Uint8Array` messages, keys, and signatures. SLH-DSA signing uses fresh randomness by default. Pass `{ deterministic: true }` to select deterministic signing and `{ context }` to bind a context of up to 255 bytes. `signPrehashed(digest, hash, secretKey, options)` and `verifyPrehashed(digest, hash, signature, publicKey, options)` accept caller-computed digests and apply the FIPS 205 prehash framing. Hash names use the ACVP spelling, such as `SHAKE-256`. Both schemes use the SHAKE parameter sets. You can reuse an existing SHAKE256 adapter with `createSlhDsaShake(shake, parameterSet)` and `createXmssShake256(shake, parameterSet)`.

The XMSS signer keeps its private material and leaf counter in its Wasm instance. The WAT signer advances the counter before signing. The API exposes the OID-prefixed public key and the remaining signature count. Key generation builds and caches the full tree, so the height-16 and height-20 parameter sets cost substantially more time and memory than height 10. The standalone XMSS implementation covers the six SHAKE256 parameter sets in SP 800-208 §§5.3–5.4.

The default signature tests check representative SLH-DSA key generation and signing cases, all SLH-DSA verification cases, height-10 XMSS key generation and signing, and all available XMSS SHAKE256 verification cases. After building, run `node tests/signatures.test.mjs --full-slh` to include all 624 SLH-DSA cases. Use `--fast-slh` to include every key and signing case for the three `f` parameter sets. The `s` sets take longer to sign.

### SLH-DSA-SHAKE

The specification is the August 2024 final FIPS 205. The fixtures use all six FIPS 205 SHAKE parameter sets. [Local FIPS 205 PDF](docs/nist/NIST.FIPS.205.pdf) · [NIST publication](https://csrc.nist.gov/pubs/fips/205/final)

The paired files under `tests/nist/slh-dsa-shake/` contain the SHAKE groups from the NIST ACVP Server samples at commit `975de31eb83d87039ec88934fdc47d8c312b892d`. The gzip files contain ordinary ACVP JSON. Match prompts to answers using `tgId` and `tcId`. The signing samples cover deterministic and randomized signing, with internal, pure external, and pre-hash external interfaces. [Pinned ACVP samples](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files) · [ACVP SLH-DSA JSON specification](https://pages.nist.gov/ACVP/draft-livelsberger-acvp-slh-dsa.html)

| Mode | Groups | Cases |
| --- | ---: | ---: |
| Key generation | 6 | 60 |
| Signature generation | 36 | 312 |
| Signature verification | 18 | 252 |

### XMSS

RFC 8391 specifies XMSS, including WOTS+ and the single-tree signing algorithm. SP 800-208 §§5 and 6 specify the NIST parameter sets and private-key generation. Consult the RFC's verified errata when implementing the algorithms. [Local RFC 8391](docs/ietf/rfc8391.txt) · [Local SP 800-208 PDF](docs/nist/NIST.SP.800-208.pdf) · [Verified RFC 8391 errata](https://www.rfc-editor.org/rfc/inline-errata/rfc8391.html)

`tests/xmss/` contains the single-tree known-answer cases published by Krzysztof Kwiatkowski at commit `f238e347b1323344208eb316df9993c923334817`. These community fixtures were generated using the XMSS reference implementation. The 176 cases cover SP 800-208's SHA-256 and SHAKE256 families, with `n` of 24 or 32 bytes and tree heights of 10, 16, or 20. Signing cases are available for height 10. Verification cases are available for the parameter sets represented by the `sigVer` directories. [Pinned XMSS fixtures](https://github.com/post-quantum-cryptography/KAT/tree/f238e347b1323344208eb316df9993c923334817/XMSS) · [Author's provenance note](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/dB53UiFVCo8/m/leT9S7MNCwAJ) · [Upstream license](tests/xmss/LICENSE)

| Mode | All XMSS cases | SHAKE256 cases |
| --- | ---: | ---: |
| Key generation | 72 | 36 |
| Signature generation | 40 | 20 |
| Signature verification | 64 | 28 |

The XMSS fixture's `signature` field contains a signature followed by the message in signing cases and positive verification cases. The `XMSS-keyGen-SHAKE256-N24-H10` set supplies a single 72-byte seed and expects keys without the four-byte OID prefix. The other key-generation sets supply `S_XMSS`, `SK_PRF`, and `I` separately and include the OID prefix in the public key.

SHA-256 checksums for the downloaded specifications

```text
8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d  NIST.FIPS.205.pdf
9ac6bee3da878e883874847b40f80d2265d6268385d8201f866581437533465f  NIST.SP.800-208.pdf
1c9af7d63cd9ba38f6be8c72bb91f56d83fcce8e158c6da89782df727130106e  rfc8391.txt
```

## NIST sources

- The official August 2015 specification is available in the repository. [Local FIPS 202 PDF](docs/nist/NIST.FIPS.202.pdf) · [NIST publication](https://csrc.nist.gov/pubs/fips/202/final)
- The eight SHAKE256 `.rsp` files in `tests/nist/` are extracted directly from NIST’s two CAVP archives. Their lengths are in bits in both archives. The Monte Carlo runner follows SHA3VS §6.3.3 and checks the complete chain in each archive. [SHA3VS](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha3vs.pdf) · [CAVP test vector downloads](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing#TestVectors)

SHA-256 checksums for the original downloads

```text
1592607831ff0908cc590632ce371c6c95e94025bb1a0c8ae90a4d0ec1ed025e  NIST.FIPS.202.pdf
69338cb9cfb1e39b91f54f34bbb82a5d3b0403eb5d77213a669fafed87efebb4  shakebittestvectors.zip
debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7  shakebytetestvectors.zip
```
