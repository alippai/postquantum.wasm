import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";
import { suites } from "../tests/validation.mjs";

const root = new URL("../", import.meta.url);
const types = {
  html: "text/html; charset=utf-8",
  css: "text/css; charset=utf-8",
  mjs: "text/javascript; charset=utf-8",
  rsp: "text/plain; charset=utf-8",
  pdf: "application/pdf",
  wasm: "application/wasm",
};
const files = new Set([
  "tests/index.html",
  "tests/page.css",
  "tests/page.mjs",
  "tests/validation.mjs",
  "src/shake256.mjs",
  "src/hash-signature.mjs",
  "src/ml-dsa-87.mjs",
  "src/kem.mjs",
  "dist/shake256.wasm",
  "docs/nist/NIST.FIPS.202.pdf",
  ...suites.map(({ path }) => path),
]);

export const server = createServer(async (request, response) => {
  const pathname = new URL(request.url, "http://127.0.0.1").pathname;
  const file = pathname === "/" ? "tests/index.html" : pathname.slice(1);
  if (!files.has(file)) {
    response.writeHead(404).end("File not found");
    return;
  }

  try {
    const content = await readFile(new URL(file, root));
    response.writeHead(200, {
      "Content-Type": types[file.split(".").at(-1)],
      "Cache-Control": "no-store",
    }).end(content);
  } catch (error) {
    console.error(error.message);
    response.writeHead(500).end("Could not read the requested test asset");
  }
});

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  server.listen(Number(process.env.PORT ?? 8080), "127.0.0.1", () => {
    console.log(`Hash test page at http://127.0.0.1:${server.address().port}/`);
  });
}
