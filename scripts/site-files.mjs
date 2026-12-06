import { copyFile, mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { suites } from "../tests/validation.mjs";

export const siteFiles = new Map([
  ["index.html", "site/index.html"],
  ...[
    "site/bench.css",
    "site/bench.mjs",
    "site/benchmark-worker.mjs",
    "tests/index.html",
    "tests/page.css",
    "tests/page.mjs",
    "tests/validation.mjs",
    "src/shake256.mjs",
    "src/hash-signature.mjs",
    "src/ml-dsa-87.mjs",
    "src/slh-dsa-shake.mjs",
    "src/xmss-shake256.mjs",
    "src/kem.mjs",
    "dist/shake256.wasm",
    "docs/nist/NIST.FIPS.202.pdf",
    ...suites.map(({ path }) => path),
  ].map(path => [path, path]),
]);

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const output = new URL("../dist/pages/", import.meta.url);
  await Promise.all(Array.from(siteFiles, async ([path, source]) => {
    const target = new URL(path, output);
    await mkdir(new URL("./", target), { recursive: true });
    await copyFile(new URL(`../${source}`, import.meta.url), target);
  }));
  console.log("Packaged dist/pages/");
}
