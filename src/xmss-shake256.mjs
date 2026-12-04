import { shake256ModuleFor } from "./shake256.mjs";
import { checkBytes, checkHashLength, withArena, withKeySeeds } from "./hash-signature.mjs";

// Parameter IDs match the records in xmss-shake256.wat.
const sets = new Map([
  ["XMSS-SHAKE256_10_256", [0, 32, 10, 32]],
  ["XMSS-SHAKE256_16_256", [1, 32, 16, 32]],
  ["XMSS-SHAKE256_20_256", [2, 32, 20, 32]],
  ["XMSS-SHAKE256_10_192", [3, 24, 10, 4]],
  ["XMSS-SHAKE256_16_192", [4, 24, 16, 4]],
  ["XMSS-SHAKE256_20_192", [5, 24, 20, 4]],
]);

function bindCore(module, parameterSet) {
  const parameters = sets.get(parameterSet);
  if (!parameters) throw new RangeError("Unknown SP 800-208 XMSS-SHAKE256 parameter set");
  const [id, n, height, prefix] = parameters;
  const capacity = 2 ** height;
  const signatureBytes = 4 + (1 + 2 * n + 3 + height) * n;
  const publicKeyBytes = 4 + 2 * n;
  const verifier = new WebAssembly.Instance(module).exports;
  const base = verifier.signature_io_base.value;

  function keyGen(secretSeed, secretPrf, publicSeed) {
    checkBytes(secretSeed, "Secret seed", n);
    checkBytes(secretPrf, "Secret PRF key", n);
    checkBytes(publicSeed, "Public seed", n);

    // One private instance per signing key. Marshal call arguments beyond its tree.
    const wasm = new WebAssembly.Instance(module).exports;
    const io = base + (2 * capacity - 1) * n;
    const publicKey = withArena(wasm, io, [3 * n, publicKeyBytes], (memory, seeds, output) => {
      memory.set(secretSeed, seeds);
      memory.set(secretPrf, seeds + n);
      memory.set(publicSeed, seeds + 2 * n);
      wasm.xmss_keygen(id, seeds, output);
      return memory.slice(output, output + publicKeyBytes);
    });

    function sign(message, index) {
      checkBytes(message, "Message");
      const workLength = prefix + 3 * n + message.length;
      checkHashLength(workLength);
      return withArena(wasm, io, [message.length, signatureBytes, workLength], (memory, input, out, work) => {
        memory.set(message, input);
        const status = index === undefined
          ? wasm.xmss_sign(input, message.length, out, work)
          : wasm.xmss_test_sign_at(index, input, message.length, out, work);
        if (status !== 0) throw new RangeError("XMSS signing key is exhausted");
        return memory.slice(out, out + signatureBytes);
      });
    }

    return {
      publicKey,
      get remainingSignatures() { return wasm.xmss_remaining(); },
      sign(message) {
        return sign(message);
      },
      destroy() {
        wasm.xmss_destroy();
      },
      signAt(index, message) {
        if (!Number.isInteger(index) || index < 0 || index >= capacity) {
          throw new RangeError("XMSS signature index is out of range");
        }
        return sign(message, index);
      },
      initialSecretKey() {
        const length = 8 + 4 * n;
        return withArena(wasm, io, [length], (memory, output) => {
          wasm.xmss_test_initial_key(output);
          return memory.slice(output, output + length);
        });
      },
    };
  }

  function verify(message, signature, publicKey) {
    checkBytes(message, "Message");
    checkBytes(signature, "Signature");
    checkBytes(publicKey, "Public key");
    if (signature.length !== signatureBytes || publicKey.length !== publicKeyBytes) return false;
    const workLength = prefix + 3 * n + message.length;
    checkHashLength(workLength);
    return withArena(verifier, base, [message.length, signatureBytes, publicKeyBytes, workLength],
      (memory, input, sig, key, work) => {
        memory.set(message, input);
        memory.set(signature, sig);
        memory.set(publicKey, key);
        return verifier.xmss_verify(id, input, message.length, sig, key, work) === 1;
      });
  }

  return { n, capacity, publicKeyBytes, signatureBytes, keyGen, verify };
}

// The vector harness uses fixed seeds and arbitrary published leaf indices.
export function xmssShake256Internal(shake, parameterSet) {
  const module = shake256ModuleFor(shake);
  if (!WebAssembly.Module.exports(module).some(({ name }) => name === "xmss_test_sign_at")) {
    throw new Error("XMSS vectors require the test Wasm build");
  }
  return bindCore(module, parameterSet);
}

function bindApi(module, parameterSet) {
  const { n, publicKeyBytes, signatureBytes, keyGen, verify } = bindCore(module, parameterSet);
  return {
    parameterSet,
    publicKeyBytes,
    signatureBytes,
    keyGen() {
      const key = withKeySeeds(n, keyGen);
      return {
        get publicKey() { return key.publicKey.slice(); },
        get remainingSignatures() { return key.remainingSignatures; },
        sign: key.sign,
        destroy: key.destroy,
      };
    },
    verify,
  };
}

export function createXmssShake256(shake, parameterSet) {
  return bindApi(shake256ModuleFor(shake), parameterSet);
}

export async function instantiateXmssShake256(wasmBytes, parameterSet) {
  return bindApi(await WebAssembly.compile(wasmBytes), parameterSet);
}
