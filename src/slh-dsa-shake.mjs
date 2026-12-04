import { shake256ModuleFor } from "./shake256.mjs";
import { checkBytes, checkHashLength, randomBytes, withArena, withKeySeeds } from "./hash-signature.mjs";

// Parameter IDs match the records in slh-dsa-shake.wat.
const sets = new Map([
  ["SLH-DSA-SHAKE-128s", [0, 16, 7856]],
  ["SLH-DSA-SHAKE-128f", [1, 16, 17088]],
  ["SLH-DSA-SHAKE-192s", [2, 24, 16224]],
  ["SLH-DSA-SHAKE-192f", [3, 24, 35664]],
  ["SLH-DSA-SHAKE-256s", [4, 32, 29792]],
  ["SLH-DSA-SHAKE-256f", [5, 32, 49856]],
]);

const digestFormats = new Map([
  ["SHA2-224", [28, 4]], ["SHA2-256", [32, 1]], ["SHA2-384", [48, 2]],
  ["SHA2-512", [64, 3]], ["SHA2-512/224", [28, 5]], ["SHA2-512/256", [32, 6]],
  ["SHA3-224", [28, 7]], ["SHA3-256", [32, 8]], ["SHA3-384", [48, 9]],
  ["SHA3-512", [64, 10]], ["SHAKE-128", [32, 11]], ["SHAKE-256", [64, 12]],
]);
const EMPTY = new Uint8Array();

function framing(context, hash) {
  checkBytes(context, "Context");
  if (context.length > 255) throw new RangeError("Context must fit in 255 bytes");
  if (hash === undefined) return { context, oid: 0 };
  const format = digestFormats.get(hash);
  if (!format) throw new RangeError("Unknown FIPS 205 prehash function");
  const [digestLength, oid] = format;
  return { context, oid, digestLength };
}

function bindCore(module, parameterSet) {
  const parameters = sets.get(parameterSet);
  if (!parameters) throw new RangeError("Unknown SLH-DSA-SHAKE parameter set");
  const [id, n, signatureBytes] = parameters;
  const wasm = new WebAssembly.Instance(module).exports;
  const base = wasm.signature_io_base.value;
  const publicKeyBytes = 2 * n;
  const secretKeyBytes = 4 * n;

  function keyGen(secretSeed, secretPrf, publicSeed) {
    checkBytes(secretSeed, "Secret seed", n);
    checkBytes(secretPrf, "Secret PRF key", n);
    checkBytes(publicSeed, "Public seed", n);
    return withArena(wasm, base, [3 * n, secretKeyBytes], (memory, seeds, key) => {
      memory.set(secretSeed, seeds);
      memory.set(secretPrf, seeds + n);
      memory.set(publicSeed, seeds + 2 * n);
      wasm.slh_keygen(id, seeds, key);
      const secretKey = memory.slice(key, key + secretKeyBytes);
      return { secretKey, publicKey: secretKey.slice(2 * n) };
    });
  }

  function run(message, key, signature, randomness, frame) {
    const signing = signature === undefined;
    checkBytes(message, frame?.oid ? "Prehash digest" : "Message", frame?.digestLength);
    checkBytes(key, signing ? "Secret key" : "Public key", signing ? secretKeyBytes : undefined);
    if (signing && randomness !== undefined) checkBytes(randomness, "Signing randomness", n);
    if (!signing) {
      checkBytes(signature, "Signature");
      if (signature.length !== signatureBytes || key.length !== publicKeyBytes) return false;
    }
    const contextLength = frame?.context.length ?? 0;
    const framedLength = frame ? 2 + contextLength + (frame.oid ? 11 : 0) + message.length : 0;
    const workLength = (frame ? framedLength : message.length) + 3 * n;
    checkHashLength(workLength);
    const sizes = [message.length, key.length, randomness?.length ?? 0,
      signatureBytes, contextLength, framedLength, workLength];
    return withArena(wasm, base, sizes, (memory, data, keyPtr, randomPtr, sig, context, framed, work) => {
      memory.set(message, data);
      memory.set(key, keyPtr);
      let messagePtr = data;
      let messageLength = message.length;
      if (frame) {
        memory.set(frame.context, context);
        messageLength = wasm.slh_frame(data, message.length, context, contextLength, frame.oid, framed);
        messagePtr = framed;
      }
      if (signing) {
        if (randomness !== undefined) memory.set(randomness, randomPtr);
        wasm.slh_sign(id, messagePtr, messageLength, keyPtr, randomness === undefined ? 0 : randomPtr, sig, work);
        return memory.slice(sig, sig + signatureBytes);
      }
      memory.set(signature, sig);
      return wasm.slh_verify(id, messagePtr, messageLength, keyPtr, sig, work) === 1;
    });
  }

  return { n, publicKeyBytes, secretKeyBytes, signatureBytes, keyGen, run };
}

// The vector harness supplies the internal message and randomness from ACVP.
export function slhDsaShakeInternal(shake, parameterSet) {
  const core = bindCore(shake256ModuleFor(shake), parameterSet);
  return {
    n: core.n,
    signatureBytes: core.signatureBytes,
    keyGen: core.keyGen,
    sign(message, secretKey, randomness) {
      return core.run(message, secretKey, undefined, randomness);
    },
    verify(message, signature, publicKey) {
      checkBytes(signature, "Signature");
      return core.run(message, publicKey, signature);
    },
  };
}

function bindApi(module, parameterSet) {
  const core = bindCore(module, parameterSet);
  const { n } = core;

  function sign(message, secretKey, { context = EMPTY, deterministic = false }, hash) {
    if (typeof deterministic !== "boolean") throw new TypeError("deterministic must be a boolean");
    const frame = framing(context, hash);
    const nonce = deterministic ? undefined : randomBytes(n);
    try {
      return core.run(message, secretKey, undefined, nonce, frame);
    } finally {
      nonce?.fill(0);
    }
  }

  return {
    parameterSet,
    publicKeyBytes: core.publicKeyBytes,
    secretKeyBytes: core.secretKeyBytes,
    signatureBytes: core.signatureBytes,
    keyGen() {
      return withKeySeeds(n, core.keyGen);
    },
    sign(message, secretKey, options = {}) {
      return sign(message, secretKey, options);
    },
    verify(message, signature, publicKey, { context = EMPTY } = {}) {
      checkBytes(signature, "Signature");
      return core.run(message, publicKey, signature, undefined, framing(context));
    },
    signPrehashed(digest, hash, secretKey, options = {}) {
      if (typeof hash !== "string") throw new TypeError("A prehash function is required");
      return sign(digest, secretKey, options, hash);
    },
    verifyPrehashed(digest, hash, signature, publicKey, { context = EMPTY } = {}) {
      if (typeof hash !== "string") throw new TypeError("A prehash function is required");
      checkBytes(signature, "Signature");
      return core.run(digest, publicKey, signature, undefined, framing(context, hash));
    },
  };
}

export function createSlhDsaShake(shake, parameterSet) {
  return bindApi(shake256ModuleFor(shake), parameterSet);
}

export async function instantiateSlhDsaShake(wasmBytes, parameterSet) {
  return bindApi(await WebAssembly.compile(wasmBytes), parameterSet);
}
