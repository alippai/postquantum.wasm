const PAGE_BYTES = 65_536;
const MAX_BITS = 0xffff_ffff;
const MAX_PACKED_BYTES = Math.ceil(MAX_BITS / 8);
const SHA3_512_BYTES = 64;
const modules = new WeakMap();
const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const setBytes = Function.call.bind(typedArray.set);
const fillBytes = Function.call.bind(typedArray.fill);
const byteLength = Function.call.bind(Object.getOwnPropertyDescriptor(typedArray, "byteLength").get);
const byteOffset = Function.call.bind(Object.getOwnPropertyDescriptor(typedArray, "byteOffset").get);
const bufferOf = Function.call.bind(Object.getOwnPropertyDescriptor(typedArray, "buffer").get);

function byteView(bytes, offset, length) {
  return new Uint8Array(bufferOf(bytes), byteOffset(bytes) + offset, length);
}

function asBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError("Sponge input must be a Uint8Array or an ArrayBuffer");
}

function checkLength(length, limit, name) {
  if (!Number.isInteger(length) || length < 0 || length > limit) {
    throw new RangeError(`${name} must be an integer from 0 to ${limit}`);
  }
}

function checkOutput(output) {
  if (!(output instanceof Uint8Array)) {
    throw new TypeError("Sponge output must be a Uint8Array");
  }
  return byteLength(output);
}

function createStream(module, rate, suffix, { chunkBytes = 16384 } = {}) {
  checkLength(chunkBytes, MAX_PACKED_BYTES, "chunkBytes");
  if (chunkBytes === 0) throw new RangeError("chunkBytes must be positive");
  const wasm = new WebAssembly.Instance(module).exports;
  const ptr = wasm.io_base.value;
  const extra = ptr + chunkBytes - wasm.memory.buffer.byteLength;
  if (extra > 0) wasm.memory.grow(Math.ceil(extra / PAGE_BYTES));
  const stage = new Uint8Array(wasm.memory.buffer, ptr, chunkBytes);
  let phase = "absorb";
  wasm.sponge_init(rate, suffix);

  function requirePhase(expected) {
    if (phase !== expected) throw new Error(`Sponge is in the ${phase} phase`);
  }

  function update(input) {
    requirePhase("absorb");
    const bytes = asBytes(input);
    const length = byteLength(bytes);
    for (let offset = 0; offset < length; offset += chunkBytes) {
      const take = Math.min(chunkBytes, length - offset);
      try {
        setBytes(stage, byteView(bytes, offset, take));
        wasm.sponge_update(ptr, take);
      } finally {
        fillBytes(stage, 0, 0, take);
      }
    }
  }

  function finalize() {
    requirePhase("absorb");
    wasm.sponge_finalize();
    phase = "squeeze";
  }

  function readInto(output) {
    const length = checkOutput(output);
    if (phase === "absorb") finalize();
    requirePhase("squeeze");
    for (let offset = 0; offset < length; offset += chunkBytes) {
      const take = Math.min(chunkBytes, length - offset);
      try {
        wasm.sponge_read(ptr, take);
        setBytes(output, new Uint8Array(wasm.memory.buffer, ptr, take), offset);
      } finally {
        fillBytes(stage, 0, 0, take);
      }
    }
    return output;
  }

  function destroy() {
    wasm.sponge_init(rate, suffix);
    fillBytes(stage, 0);
    phase = "destroyed";
  }

  if (suffix === 6) {
    function digestInto(output) {
      if (checkOutput(output) !== SHA3_512_BYTES) throw new RangeError("SHA3-512 output must be 64 bytes");
      finalize();
      try {
        return readInto(output);
      } finally {
        destroy();
      }
    }
    return { update, digestInto, digest: () => digestInto(new Uint8Array(SHA3_512_BYTES)), destroy };
  }
  return {
    update, finalize, readInto, destroy,
    read(bytes) {
      checkLength(bytes, MAX_PACKED_BYTES, "Output byte length");
      return readInto(new Uint8Array(bytes));
    },
  };
}

export async function instantiateShake256(wasmBytes, { maxInputBytes, maxOutputBytes } = {}) {
  const fixedCapacity = maxInputBytes !== undefined || maxOutputBytes !== undefined;
  if (fixedCapacity) {
    checkLength(maxInputBytes, MAX_PACKED_BYTES, "maxInputBytes");
    checkLength(maxOutputBytes, MAX_PACKED_BYTES, "maxOutputBytes");
  }

  const { instance, module } = await WebAssembly.instantiate(wasmBytes);
  const { memory, io_base: ioBase, shake256: callWasm, sha3_512: callSha3, sponge_wipe_io: wipe } = instance.exports;
  const inputPtr = ioBase.value;

  function outputPtrAfter(inputBytes) {
    return Math.ceil((inputPtr + inputBytes) / 16) * 16;
  }

  function reserve(end) {
    const extraBytes = end - memory.buffer.byteLength;
    if (extraBytes > 0) memory.grow(Math.ceil(extraBytes / PAGE_BYTES));
  }

  const fixedOutputPtr = fixedCapacity ? outputPtrAfter(maxInputBytes) : undefined;
  if (fixedCapacity) reserve(fixedOutputPtr + maxOutputBytes);

  function run(input, inputBits, outputBits, output, digest = false) {
    const available = byteLength(input);
    checkLength(inputBits, Math.min(available * 8, MAX_BITS), "Input bit length");
    checkLength(outputBits, MAX_BITS, "Output bit length");

    const inputBytes = Math.ceil(inputBits / 8);
    const outputBytes = Math.ceil(outputBits / 8);
    if (fixedCapacity) {
      checkLength(inputBytes, maxInputBytes, "Input byte length");
      checkLength(outputBytes, maxOutputBytes, "Output byte length");
    }
    if (output !== undefined && outputBytes > byteLength(output)) {
      throw new RangeError(`Output buffer must hold ${outputBytes} bytes`);
    }
    if (outputBytes === 0) return output ?? new Uint8Array(0);

    const outputPtr = fixedOutputPtr ?? outputPtrAfter(inputBytes);
    if (!fixedCapacity) reserve(outputPtr + outputBytes);

    const buffer = memory.buffer;
    try {
      const message = inputBytes === available ? input : byteView(input, 0, inputBytes);
      setBytes(new Uint8Array(buffer, inputPtr, inputBytes), message);
      const status = digest
        ? callSha3(inputPtr, inputBytes, outputPtr)
        : callWasm(inputPtr, inputBits, outputPtr, outputBits);
      if (status !== 0) throw new Error(`Sponge Wasm returned status ${status}`);

      const result = new Uint8Array(buffer, outputPtr, outputBytes);
      if (output === undefined) return new Uint8Array(result);
      setBytes(output, result);
      return output;
    } finally {
      wipe(inputPtr, inputBytes, outputPtr, outputBytes);
    }
  }

  const api = {
    sha3_512(input) {
      const bytes = asBytes(input);
      return run(bytes, byteLength(bytes) * 8, SHA3_512_BYTES * 8, undefined, true);
    },
    sha3_512Into(input, output) {
      const bytes = asBytes(input);
      if (checkOutput(output) !== SHA3_512_BYTES) throw new RangeError("SHA3-512 output must be 64 bytes");
      return run(bytes, byteLength(bytes) * 8, SHA3_512_BYTES * 8, output, true);
    },
    createSha3_512Stream(options) {
      return createStream(module, 72, 6, options);
    },
    createShake128Stream(options) {
      return createStream(module, 168, 31, options);
    },
    createShake256Stream(options) {
      return createStream(module, 136, 31, options);
    },
    shake256(input, outputBytes) {
      const bytes = asBytes(input);
      checkLength(outputBytes, Math.floor(MAX_BITS / 8), "Output byte length");
      return run(bytes, byteLength(bytes) * 8, outputBytes * 8);
    },
    shake256Bits(input, inputBits, outputBits) {
      return run(asBytes(input), inputBits, outputBits);
    },
    shake256Into(input, output) {
      const bytes = asBytes(input);
      return run(bytes, byteLength(bytes) * 8, checkOutput(output) * 8, output);
    },
    shake256BitsInto(input, inputBits, output, outputBits) {
      checkOutput(output);
      return run(asBytes(input), inputBits, outputBits, output);
    },
  };
  modules.set(api, module);
  return api;
}

// Signature and KEM factories reuse the compiled module with private memory.
export function shake256ModuleFor(api) {
  const module = modules.get(api);
  if (!module) throw new TypeError("Expected an adapter from instantiateShake256");
  return module;
}
