const PAGE_BYTES = 65_536;
const MAX_HASH_BYTES = 0x1fff_ffff;

export function checkBytes(value, name, length) {
  if (!(value instanceof Uint8Array)) throw new TypeError(name + " must be a Uint8Array");
  if (length !== undefined && value.length !== length) {
    throw new RangeError(name + " must be " + length + " bytes");
  }
}

export function checkHashLength(length) {
  if (length > MAX_HASH_BYTES) throw new RangeError("Message exceeds the SHAKE256 ABI length limit");
}

export function randomBytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function withKeySeeds(n, keyGen) {
  const seeds = randomBytes(3 * n);
  try {
    return keyGen(seeds.subarray(0, n), seeds.subarray(n, 2 * n), seeds.subarray(2 * n));
  } finally {
    seeds.fill(0);
  }
}

export function withArena(wasm, start, sizes, run) {
  let end = start;
  const pointers = sizes.map(size => {
    const aligned = Math.ceil(end / 16) * 16;
    end = aligned + size;
    return aligned;
  });
  const extra = end - wasm.memory.buffer.byteLength;
  if (extra > 0) wasm.memory.grow(Math.ceil(extra / PAGE_BYTES));
  const memory = new Uint8Array(wasm.memory.buffer);
  try {
    return run(memory, ...pointers);
  } finally {
    wasm.signature_wipe_io(start, end - start);
  }
}
