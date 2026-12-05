# Cryptographic code generation checks

`npm run test:codegen` runs on the Ubuntu x86-64 Node.js 22, 24, and 26 jobs. It disassembles the release Wasm in V8's Liftoff and optimizing tiers. The build produces a second copy with function names and the test checks that its standard sections match the release binary. The native check requires a complete instruction listing for every function. [V8 compilation pipeline](https://v8.dev/docs/wasm-compilation-pipeline)

## Checks

- Both tiers reject hardware division, floating-point division and square root, gathers and scatters, and string instructions that stop on a comparison. The release module also rejects Wasm integer division and remainder, memory growth, indirect calls, and host imports.
- The Wasm dataflow check traces secret parameters and loaded values through selected arithmetic, buffer selection, comparison, and permutation kernels. It rejects secret-dependent branches, memory addresses, and arguments to callees that require public values. Lengths, rates, and loop counters can drive control flow.
- Nine straight-line reduction and selection kernels receive an additional branch check on their standalone native bodies. V8 stack and interrupt checks are allowed. The register-only arithmetic helpers allow fixed stack, constant-pool, and isolate metadata addresses. Compiled fixtures verify that the check detects hardware division and conditional branches.

The branch and address policies cover the kernels listed in the test. Algorithm-level rejection loops, other native engines, and hardware timing effects are outside this regression check. [Timing side-channel guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/secure-coding/mitigate-timing-side-channel-crypto-implementation.html)

## Reference observations

| Build inspected | Machine-code observation |
| --- | --- |
| Ubuntu OpenSSL 3.5.5 (`3.5.5-1ubuntu3.8`, amd64 static library) | `scalar_compress` and the Keccak permutation emitted no hardware division. The Keccak round loop branches on a fixed schedule. `ossl_sha3_squeeze` emits a divide for public output length and block size. |
| fips-crypto 1.0.0 browser Wasm, Node.js 26.14.0 x64 | `mlKem1024Decapsulate` contains Wasm remainder and division by 3329 on the recovered coefficient path. Liftoff emitted `idivl` and `divl` in that function. The optimizing tier removed both hardware divisions from that function body. |
| AWASM Keccak 0.1.4, Node.js 26.14.0 x64 | The permutation uses SIMD bitwise instructions. Liftoff emitted hardware divides for public block and alignment arithmetic in the Wasm adapters. The optimizing tier emitted none across the five function bodies. |

[Ubuntu package history](https://ubuntu.com/security/notices/USN-9466-1) · [OpenSSL squeeze source](https://github.com/openssl/openssl/blob/openssl-3.5.5/crypto/sha/sha3.c) · [fips-crypto](https://github.com/fzheng/fips-crypto) · [AWASM Keccak](https://github.com/paulmillr/awasm-noble)
