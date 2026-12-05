import { mkdir, readFile, writeFile } from "node:fs/promises";
import wabt from "wabt";

const files = [
  "shake256", "keccak-p1600", "shake-pair", "signature-common", "slh-dsa-shake", "xmss-shake256",
  "kem-common", "sponge-stream", "ml-kem-1024", "frodo-kem-1344-shake", "hqc-5",
  "classic-mceliece-8192128", "ml-dsa-87",
];
const [sponge, ...fields] = await Promise.all(files.map(name =>
  readFile(new URL("../src/" + name + ".wat", import.meta.url), "utf8")
));
// The additional WAT files contribute fields to the SHAKE256 module.
const source = [sponge.trimEnd().slice(0, -1), ...fields].join("\n");
const compiler = await wabt();
await mkdir(new URL("../dist/", import.meta.url), { recursive: true });

async function build(name, extraFields = "", writeDebugNames = false) {
  const module = compiler.parseWat("shake256.wat", source + "\n" + extraFields + "\n)", {
    bulk_memory: true,
    simd: true,
    relaxed_simd: false,
    threads: false,
  });
  try {
    module.resolveNames();
    module.validate();
    const { buffer } = module.toBinary({ write_debug_names: writeDebugNames });
    await WebAssembly.compile(buffer);
    await writeFile(new URL("../dist/" + name, import.meta.url), buffer);
    console.log("Built dist/" + name);
  } finally {
    module.destroy();
  }
}

await build("shake256.wasm");
if (process.argv.includes("--codegen")) {
  await build("shake256-codegen.wasm", "", true);
}
if (process.argv.includes("--test")) {
  const testFields = await Promise.all(["xmss-kat.wat", "kem-kat.wat"].map(file =>
    readFile(new URL("../tests/" + file, import.meta.url), "utf8")
  ));
  await build("shake256-test.wasm", testFields.join("\n"));
}
