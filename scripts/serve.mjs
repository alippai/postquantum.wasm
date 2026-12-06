import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";
import { siteFiles } from "./site-files.mjs";

const root = new URL("../", import.meta.url);
const types = {
  html: "text/html; charset=utf-8",
  css: "text/css; charset=utf-8",
  mjs: "text/javascript; charset=utf-8",
  rsp: "text/plain; charset=utf-8",
  pdf: "application/pdf",
  wasm: "application/wasm",
};
export function createSiteServer(basePath = "/") {
  return createServer(async (request, response) => {
    const pathname = new URL(request.url, "http://127.0.0.1").pathname;
    const path = pathname.slice(basePath.length);
    const file = pathname.startsWith(basePath) &&
      siteFiles.get(path.endsWith("/") || !path ? path + "index.html" : path);
    if (!file) {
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
}

export const server = createSiteServer();

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  server.listen(Number(process.env.PORT ?? 8080), "127.0.0.1", () => {
    console.log(`Browser test bench at http://127.0.0.1:${server.address().port}/`);
  });
}
