import { mkdir, readFile, writeFile } from "node:fs/promises";
import wabt from "wabt";

const files = [
  "shake256", "shake-pair", "signature-common", "slh-dsa-shake", "xmss-shake256",
  "kem-common", "ml-kem-1024", "frodo-kem-1344-shake", "hqc-5",
  "classic-mceliece-8192128",
];
const [sponge, ...fields] = await Promise.all(files.map(name =>
  readFile(new URL("../src/" + name + ".wat", import.meta.url), "utf8")
));
// The additional WAT files contribute fields to the SHAKE256 module.
const source = [sponge.trimEnd().slice(0, -1), ...fields, ")"].join("\n");
const compiler = await wabt();
const module = compiler.parseWat("shake256.wat", source, {
  bulk_memory: true,
  simd: true,
  threads: false,
});

try {
  module.resolveNames();
  module.validate();
  const { buffer } = module.toBinary({ write_debug_names: true });
  await WebAssembly.compile(buffer);
  await mkdir(new URL("../dist/", import.meta.url), { recursive: true });
  await writeFile(new URL("../dist/shake256.wasm", import.meta.url), buffer);
  console.log("Built dist/shake256.wasm");
} finally {
  module.destroy();
}
