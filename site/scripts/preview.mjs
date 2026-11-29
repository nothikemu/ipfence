// Serves dist/ the way GitHub Pages would, under the configured base path.
// Listens on this computer only.
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, join, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import config from "../site.config.mjs";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)), config.outDir);
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".woff2": "font/woff2",
  ".xml": "application/xml; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

export async function serve({ port = 4173 } = {}) {
  const base = config.basePath;

  const server = createServer(async (request, response) => {
    const send = (status, type, body, headers = {}) => {
      response.writeHead(status, { "content-type": type, "cache-control": "no-store", ...headers });
      response.end(request.method === "HEAD" ? undefined : body);
    };
    const redirect = (to) => send(302, TYPES[".txt"], "", { location: to });
    const missing = async () => send(404, TYPES[".html"], await readFile(join(root, "404.html")).catch(() => "not built: run npm run build"));

    try {
      const url = new URL(request.url, "http://localhost");
      const path = decodeURIComponent(url.pathname);
      if (path === "/" && base !== "/") return redirect(base);
      if (!path.startsWith(base)) return await missing();
      let file = resolve(root, "." + sep + path.slice(base.length));
      if (file !== root && !file.startsWith(root + sep)) return await missing();
      const info = await stat(file).catch(() => null);
      if (info?.isDirectory()) {
        if (!path.endsWith("/")) return redirect(url.pathname + "/" + url.search);
        file = join(file, "index.html");
      }
      const body = await readFile(file).catch(() => null);
      if (body === null) return await missing();
      send(200, TYPES[extname(file)] ?? "application/octet-stream", body);
    } catch {
      send(400, TYPES[".txt"], "bad request");
    }
  });

  await new Promise((done, failed) => {
    server.once("error", failed);
    server.listen(port, "127.0.0.1", done);
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  return { origin, url: origin + base, close: () => new Promise((done) => server.close(done)) };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const { url } = await serve({ port: Number(process.env.PORT) || 4173 });
  console.log(`preview at ${url}  (Ctrl+C to stop)`);
}
