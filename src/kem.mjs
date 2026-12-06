import { checkBytes, randomBytes } from "./hash-signature.mjs";
import { shake256ModuleFor } from "./shake256.mjs";

const PAGE_BYTES = 65_536;
const SCRATCH_BASE = 16_384;
const SHARED_SECRET_BYTES = 32;

// Wasm export prefix, wire sizes (public key, secret key, ciphertext), entropy sizes.
const schemes = new Map([
  ["ML-KEM-768", ["ml_kem_768", 1184, 2400, 1088, 64, 32]],
  ["ML-KEM-1024", ["ml_kem", 1568, 3168, 1568, 64, 32]],
  ["HQC-5", ["hqc", 7237, 32, 14421, 32, 48]],
  ["Classic-McEliece-8192128", ["mceliece", 1357824, 14120, 208, 32, 256]],
  ["FrodoKEM-1344-SHAKE", ["frodo", 21520, 43088, 21696, 112, 96]],
]);

function withEntropy(size, operation) {
  const entropy = randomBytes(size);
  try {
    return operation(entropy);
  } finally {
    entropy.fill(0);
  }
}

function reserveArena(wasm, base, sizes) {
  let end = base;
  const pointers = sizes.map(size => {
    const address = Math.ceil(end / 16) * 16;
    end = address + size;
    return address;
  });
  const extra = end - wasm.memory.buffer.byteLength;
  if (extra > 0) wasm.memory.grow(Math.ceil(extra / PAGE_BYTES));
  return { memory: new Uint8Array(wasm.memory.buffer), pointers, end };
}

function bindPreparedKey(module, prefix, secretKey, ciphertextBytes) {
  const wasm = new WebAssembly.Instance(module).exports;
  const prepare = wasm[prefix + "_prepare_decapsulation"];
  const decapsulate = wasm[prefix + "_decapsulate_prepared"];
  const base = wasm[prefix + "_io_base"].value;
  const { memory, pointers: [stagedKey, ciphertext, shared, prepared], end } =
    reserveArena(wasm, base, [
      secretKey.length, ciphertextBytes, SHARED_SECRET_BYTES, wasm[prefix + "_prepared_key_bytes"].value,
    ]);
  let ready = false;
  try {
    memory.set(secretKey, stagedKey);
    ready = prepare(stagedKey, prepared) === 1;
    if (!ready) throw new RangeError("Invalid KEM secret key encoding");
  } finally {
    const start = ready ? base : SCRATCH_BASE;
    wasm.signature_wipe_io(start, (ready ? prepared : end) - start);
  }

  return {
    decapsulate(input) {
      if (!ready) throw new Error("KEM decapsulator has been destroyed");
      checkBytes(input, "Ciphertext", ciphertextBytes);
      let finished = false;
      try {
        memory.set(input, ciphertext);
        finished = decapsulate(ciphertext, prepared, shared) === 1;
        if (!finished) throw new Error("Prepared KEM decapsulation failed");
        return memory.slice(shared, shared + SHARED_SECRET_BYTES);
      } finally {
        const start = finished ? base : SCRATCH_BASE;
        wasm.signature_wipe_io(start, prepared - start);
      }
    },
    destroy() {
      wasm.signature_wipe_io(SCRATCH_BASE, end - SCRATCH_BASE);
      ready = false;
    },
  };
}

function bindCore(module, algorithm) {
  const parameters = schemes.get(algorithm === "HQC-256" ? "HQC-5" : algorithm);
  if (!parameters) throw new RangeError("Unknown KEM parameter set");
  const [prefix, publicKeyBytes, secretKeyBytes, ciphertextBytes, keyGenBytes, encapsulateBytes] = parameters;
  const wasm = new WebAssembly.Instance(module).exports;
  const generate = wasm[prefix + "_keygen"];
  const encapsulate = wasm[prefix + "_encapsulate"];
  const decapsulate = wasm[prefix + "_decapsulate"];

  const base = wasm[prefix + "_io_base"].value;
  const { memory, pointers: [seed, pk, sk, ct, shared], end } = reserveArena(wasm, base, [
    Math.max(keyGenBytes, encapsulateBytes), publicKeyBytes, secretKeyBytes, ciphertextBytes, SHARED_SECRET_BYTES,
  ]);

  function run(operation) {
    let finished = false;
    try {
      const result = operation();
      finished = true;
      return result;
    } finally {
      // Wasm erases its own scratch on normal returns. Keep full cleanup after traps.
      const start = finished ? base : SCRATCH_BASE;
      wasm.signature_wipe_io(start, end - start);
    }
  }

  return {
    publicKeyBytes, secretKeyBytes, ciphertextBytes, sharedSecretBytes: SHARED_SECRET_BYTES,
    keyGenBytes, encapsulateBytes,
    keyGen(entropy) {
      checkBytes(entropy, "Key generation entropy", keyGenBytes);
      return run(() => {
        memory.set(entropy, seed);
        if (generate(seed, pk, sk) !== 1) throw new Error("KEM key generation failed");
        return {
          publicKey: memory.slice(pk, pk + publicKeyBytes),
          secretKey: memory.slice(sk, sk + secretKeyBytes),
        };
      });
    },
    encapsulate(publicKey, entropy) {
      checkBytes(publicKey, "Public key", publicKeyBytes);
      checkBytes(entropy, "Encapsulation entropy", encapsulateBytes);
      return run(() => {
        memory.set(publicKey, pk);
        memory.set(entropy, seed);
        const status = encapsulate(seed, pk, ct, shared);
        if (status === -1) return undefined; // Classic McEliece needs another uniform sample.
        if (status !== 1) throw new RangeError("Invalid KEM public key encoding");
        return {
          ciphertext: memory.slice(ct, ct + ciphertextBytes),
          sharedSecret: memory.slice(shared, shared + SHARED_SECRET_BYTES),
        };
      });
    },
    decapsulate(ciphertext, secretKey) {
      checkBytes(ciphertext, "Ciphertext", ciphertextBytes);
      checkBytes(secretKey, "Secret key", secretKeyBytes);
      return run(() => {
        memory.set(ciphertext, ct);
        memory.set(secretKey, sk);
        if (decapsulate(ct, sk, shared) !== 1) throw new RangeError("Invalid KEM secret key encoding");
        return memory.slice(shared, shared + SHARED_SECRET_BYTES);
      });
    },
    ...(wasm[prefix + "_prepare_decapsulation"] && {
      prepareDecapsulator(secretKey) {
        checkBytes(secretKey, "Secret key", secretKeyBytes);
        return bindPreparedKey(module, prefix, secretKey, ciphertextBytes);
      },
    }),
  };
}

// Known-answer tests supply the randomness consumed by each WAT operation.
export function kemInternal(shake, algorithm) {
  return bindCore(shake256ModuleFor(shake), algorithm);
}

function bindApi(module, algorithm) {
  const core = bindCore(module, algorithm);
  const { publicKeyBytes, secretKeyBytes, ciphertextBytes, sharedSecretBytes } = core;
  return {
    algorithm, publicKeyBytes, secretKeyBytes, ciphertextBytes, sharedSecretBytes,
    keyGen() {
      return withEntropy(core.keyGenBytes, core.keyGen);
    },
    encapsulate(publicKey) {
      let result;
      do {
        result = withEntropy(core.encapsulateBytes, entropy => core.encapsulate(publicKey, entropy));
      } while (result === undefined);
      return result;
    },
    decapsulate: core.decapsulate,
    ...(core.prepareDecapsulator && { prepareDecapsulator: core.prepareDecapsulator }),
  };
}

export function createKem(shake, algorithm) {
  return bindApi(shake256ModuleFor(shake), algorithm);
}

export async function instantiateKem(wasmBytes, algorithm) {
  return bindApi(await WebAssembly.compile(wasmBytes), algorithm);
}
