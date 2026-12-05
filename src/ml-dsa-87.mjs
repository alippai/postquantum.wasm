import { shake256ModuleFor } from "./shake256.mjs";
import { checkBytes, checkHashLength, randomBytes, signatureFraming, withArena } from "./hash-signature.mjs";

const SEED_BYTES = 32;
const PUBLIC_KEY_BYTES = 2592;
const SECRET_KEY_BYTES = 4896;
const SIGNATURE_BYTES = 4627;
const SCRATCH_BASE = 16384;
const PAGE_BYTES = 65536;
const EMPTY = new Uint8Array();

function bindCore(module, { maxMessageBytes } = {}) {
  if (maxMessageBytes !== undefined) {
    if (!Number.isSafeInteger(maxMessageBytes) || maxMessageBytes < 0) {
      throw new RangeError("maxMessageBytes must be a nonnegative integer");
    }
    checkHashLength(maxMessageBytes + 268);
  }
  const wasm = new WebAssembly.Instance(module).exports;
  const ioBase = wasm.ml_dsa_io_base.value;
  const scratchBytes = ioBase - SCRATCH_BASE;
  const capacity = maxMessageBytes ?? 16384;
  // Reserve space for both staged and framed inputs, keys, and region alignment.
  const end = ioBase + 2 * capacity + SECRET_KEY_BYTES + SIGNATURE_BYTES + SEED_BYTES + 255 + 268 + 96;
  wasm.memory.grow(Math.ceil(end / PAGE_BYTES) - wasm.memory.buffer.byteLength / PAGE_BYTES);

  function keyGen(seed) {
    checkBytes(seed, "Seed", SEED_BYTES);
    return withArena(wasm, SCRATCH_BASE, [scratchBytes, SEED_BYTES, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES],
      (memory, _scratch, seedPtr, pk, sk) => {
        memory.set(seed, seedPtr);
        wasm.ml_dsa_keygen(seedPtr, pk, sk);
        return { publicKey: memory.slice(pk, pk + PUBLIC_KEY_BYTES), secretKey: memory.slice(sk, sk + SECRET_KEY_BYTES) };
      });
  }

  function run(message, key, signature, randomness, frame, externalMu = false) {
    const signing = signature === undefined;
    checkBytes(message, frame?.oid ? "Prehash digest" : "Message", externalMu ? 64 : frame?.digestLength);
    if (maxMessageBytes !== undefined && message.length > maxMessageBytes) {
      throw new RangeError("Message exceeds maxMessageBytes");
    }
    checkBytes(key, signing ? "Secret key" : "Public key", signing ? SECRET_KEY_BYTES : undefined);
    if (signing) {
      if (randomness !== undefined) checkBytes(randomness, "Signing randomness", SEED_BYTES);
    } else {
      checkBytes(signature, "Signature");
      if (signature.length !== SIGNATURE_BYTES || key.length !== PUBLIC_KEY_BYTES) return false;
    }
    const contextLength = frame?.context.length ?? 0;
    const framedLength = frame ? message.length + contextLength + 2 + (frame.oid ? 11 : 0) : 0;
    checkHashLength(frame ? framedLength : message.length);
    const sizes = [scratchBytes, message.length, key.length, SIGNATURE_BYTES,
      randomness?.length ?? 0, contextLength, framedLength];
    return withArena(wasm, SCRATCH_BASE, sizes, (memory, _scratch, msg, keyPtr, sig, rnd, context, framed) => {
      memory.set(message, msg);
      memory.set(key, keyPtr);
      let messagePtr = msg;
      let messageLength = message.length;
      if (frame) {
        memory.set(frame.context, context);
        messageLength = wasm.slh_frame(msg, message.length, context, contextLength, frame.oid, framed);
        messagePtr = framed;
      }
      if (signing) {
        if (randomness !== undefined) memory.set(randomness, rnd);
        const status = wasm.ml_dsa_sign(messagePtr, messageLength, keyPtr, randomness === undefined ? 0 : rnd,
          sig, Number(externalMu));
        if (status !== 1) throw new Error("ML-DSA signing attempt limit reached");
        return memory.slice(sig, sig + SIGNATURE_BYTES);
      }
      memory.set(signature, sig);
      return wasm.ml_dsa_verify(messagePtr, messageLength, keyPtr, sig, Number(externalMu)) === 1;
    });
  }

  return { keyGen, run };
}

// ACVP supplies the seed, signing randomness, and sometimes the internal message representative.
function internalFraming(externalMu, context, hash) {
  if (typeof externalMu !== "boolean") throw new TypeError("externalMu must be a boolean");
  if (externalMu && (context !== undefined || hash !== undefined)) {
    throw new RangeError("An external ML-DSA representative already binds its framing");
  }
  if (context === undefined && hash === undefined) return undefined;
  return signatureFraming(context === undefined ? EMPTY : context, hash);
}

export function mlDsa87Internal(shake) {
  const { keyGen, run } = bindCore(shake256ModuleFor(shake));
  return {
    keyGen,
    sign(message, secretKey, randomness, { externalMu = false, context, hash } = {}) {
      const frame = internalFraming(externalMu, context, hash);
      return run(message, secretKey, undefined, randomness, frame, externalMu);
    },
    verify(message, signature, publicKey, { externalMu = false, context, hash } = {}) {
      checkBytes(signature, "Signature");
      const frame = internalFraming(externalMu, context, hash);
      return run(message, publicKey, signature, undefined, frame, externalMu);
    },
  };
}

function bindApi(module, options) {
  const { keyGen, run } = bindCore(module, options);

  function sign(message, secretKey, { context = EMPTY, deterministic = false }, hash) {
    if (typeof deterministic !== "boolean") throw new TypeError("deterministic must be a boolean");
    const frame = signatureFraming(context, hash);
    const randomness = deterministic ? undefined : randomBytes(SEED_BYTES);
    try {
      return run(message, secretKey, undefined, randomness, frame);
    } finally {
      randomness?.fill(0);
    }
  }

  return {
    parameterSet: "ML-DSA-87",
    publicKeyBytes: PUBLIC_KEY_BYTES,
    secretKeyBytes: SECRET_KEY_BYTES,
    signatureBytes: SIGNATURE_BYTES,
    keyGen() {
      const seed = randomBytes(SEED_BYTES);
      try {
        return keyGen(seed);
      } finally {
        seed.fill(0);
      }
    },
    sign(message, secretKey, signingOptions = {}) {
      return sign(message, secretKey, signingOptions);
    },
    verify(message, signature, publicKey, { context = EMPTY } = {}) {
      checkBytes(signature, "Signature");
      return run(message, publicKey, signature, undefined, signatureFraming(context));
    },
    signPrehashed(digest, hash, secretKey, signingOptions = {}) {
      if (typeof hash !== "string") throw new TypeError("A prehash function is required");
      return sign(digest, secretKey, signingOptions, hash);
    },
    verifyPrehashed(digest, hash, signature, publicKey, { context = EMPTY } = {}) {
      if (typeof hash !== "string") throw new TypeError("A prehash function is required");
      checkBytes(signature, "Signature");
      return run(digest, publicKey, signature, undefined, signatureFraming(context, hash));
    },
  };
}

export function createMlDsa87(shake, options) {
  return bindApi(shake256ModuleFor(shake), options);
}

export async function instantiateMlDsa87(wasmBytes, options) {
  return bindApi(await WebAssembly.compile(wasmBytes), options);
}
