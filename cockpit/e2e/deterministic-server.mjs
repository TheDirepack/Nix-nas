import {createReadStream, existsSync, readFileSync, statSync} from "node:fs";
import {createServer} from "node:http";
import {extname, isAbsolute, join, relative, resolve} from "node:path";

const here = import.meta.dirname;
const cockpitRoot = resolve(here, "..", "dist");
const wizardRoot = resolve(here, "..", "..", "setup", "first-start-wizard", "dist");
const unlockRoot = resolve(here, "../../web/unlock");
const runtimeStub = readFileSync(join(here, "cockpit-runtime-stub.js"));
for (const root of [cockpitRoot, wizardRoot]) {
  if (!existsSync(join(root, "index.html"))) {
    console.error(`${root} is missing. Run npm ci and npm run build in the directory above it.`);
    process.exit(1);
  }
}
const port = Number(process.env.PORT || 4173);
// The policy of the appliance, so that a violation fails here.
const wizardCsp = /wizardCsp = "([^"]+)"/.exec(
  readFileSync(resolve(here, "../../modules/nas/config/caddy-select.nix"), "utf8"),
)[1];
const types = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
};

function assetFor(url) {
  const pathname = decodeURIComponent(new URL(url, "http://127.0.0.1").pathname);
  if (pathname === "/base1/cockpit.js") return {stub: true};
  if (!pathname.startsWith("/")) return null;
  const isWizard = pathname === "/setup" || pathname.startsWith("/setup/");
  const isUnlock = pathname.startsWith("/unlock/");
  const root = isWizard ? wizardRoot : isUnlock ? unlockRoot : cockpitRoot;
  const relativePath = isWizard
    ? pathname === "/setup" || pathname === "/setup/"
      ? "index.html"
      : pathname.slice("/setup/".length)
    : isUnlock
      ? pathname.slice("/unlock/".length) || "index.html"
      : `.${pathname}`;
  const asset = resolve(root, relativePath);
  const withinRoot = relative(root, asset);
  if (withinRoot.startsWith("..") || isAbsolute(withinRoot)) return null;
  try {
    return statSync(asset).isFile() ? {asset, wizard: isWizard} : null;
  } catch (_error) {
    return null;
  }
}

const server = createServer((request, response) => {
  // Without a session the sign-in page answers, as on the appliance. WebKit
  // cannot take a redirect from route.fulfill.
  if (request.url.startsWith("/setup/api/")) {
    response.writeHead(302, {Location: "/setup/"});
    response.end();
    return;
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    response.writeHead(405, {Allow: "GET, HEAD"});
    response.end();
    return;
  }
  let target;
  try {
    target = assetFor(request.url || "/");
  } catch (_error) {
    target = null;
  }
  if (!target) {
    response.writeHead(404);
    response.end();
    return;
  }
  const body = target.stub ? runtimeStub : null;
  response.writeHead(200, {
    "Cache-Control": "no-store",
    ...(target.wizard ? {"Content-Security-Policy": wizardCsp} : {}),
    "Content-Length": body ? body.length : statSync(target.asset).size,
    "Content-Type": body
      ? "application/javascript; charset=utf-8"
      : types[extname(target.asset)] || "application/octet-stream",
  });
  if (request.method === "HEAD") {
    response.end();
  } else if (body) {
    response.end(body);
  } else {
    createReadStream(target.asset).pipe(response);
  }
});

const shutdown = () => server.close(() => process.exit(0));
process.once("SIGTERM", shutdown);
process.once("SIGINT", shutdown);
server.listen(port, "127.0.0.1");
