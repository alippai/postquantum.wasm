const PAGE_BYTES = 65_536;
const MAX_BITS = 0xffff_ffff;
const MAX_PACKED_BYTES = Math.ceil(MAX_BITS / 8);
const modules = new WeakMap();

function asBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError("SHAKE256 input must be a Uint8Array or an ArrayBuffer");
}

function checkLength(length, limit, name) {
  if (!Number.isInteger(length) || length < 0 || length > limit) {
    throw new RangeError(`${name} must be an integer from 0 to ${limit}`);
  }
}

function checkOutput(output) {
  if (!(output instanceof Uint8Array)) {
    throw new TypeError("SHAKE256 output must be a Uint8Array");
  }
}

export async function instantiateShake256(wasmBytes, { maxInputBytes, maxOutputBytes } = {}) {
  const fixedCapacity = maxInputBytes !== undefined || maxOutputBytes !== undefined;
  if (fixedCapacity) {
    checkLength(maxInputBytes, MAX_PACKED_BYTES, "maxInputBytes");
    checkLength(maxOutputBytes, MAX_PACKED_BYTES, "maxOutputBytes");
  }

  const { instance, module } = await WebAssembly.instantiate(wasmBytes);
  const { memory, io_base: ioBase, shake256: callWasm } = instance.exports;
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

  function run(input, inputBits, outputBits, output) {
    checkLength(inputBits, Math.min(input.byteLength * 8, MAX_BITS), "Input bit length");
    checkLength(outputBits, MAX_BITS, "Output bit length");

    const inputBytes = Math.ceil(inputBits / 8);
    const outputBytes = Math.ceil(outputBits / 8);
    if (fixedCapacity) {
      checkLength(inputBytes, maxInputBytes, "Input byte length");
      checkLength(outputBytes, maxOutputBytes, "Output byte length");
    }
    if (output !== undefined && outputBytes > output.byteLength) {
      throw new RangeError(`Output buffer must hold ${outputBytes} bytes`);
    }
    if (outputBytes === 0) return output ?? new Uint8Array(0);

    const outputPtr = fixedOutputPtr ?? outputPtrAfter(inputBytes);
    if (!fixedCapacity) reserve(outputPtr + outputBytes);

    const message = inputBytes === input.byteLength ? input : input.subarray(0, inputBytes);
    new Uint8Array(memory.buffer, inputPtr, inputBytes).set(message);
    const status = callWasm(inputPtr, inputBits, outputPtr, outputBits);
    if (status !== 0) throw new Error(`SHAKE256 Wasm returned status ${status}`);

    const result = new Uint8Array(memory.buffer, outputPtr, outputBytes);
    if (output === undefined) return result.slice();
    output.set(result);
    return output;
  }

  const api = {
    shake256(input, outputBytes) {
      const bytes = asBytes(input);
      checkLength(outputBytes, Math.floor(MAX_BITS / 8), "Output byte length");
      return run(bytes, bytes.byteLength * 8, outputBytes * 8);
    },
    shake256Bits(input, inputBits, outputBits) {
      return run(asBytes(input), inputBits, outputBits);
    },
    shake256Into(input, output) {
      const bytes = asBytes(input);
      checkOutput(output);
      return run(bytes, bytes.byteLength * 8, output.byteLength * 8, output);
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
