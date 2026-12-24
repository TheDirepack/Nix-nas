#!/usr/bin/env node
import {copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync} from "node:fs";
import {join, resolve} from "node:path";
import process from "node:process";

const root = import.meta.dirname;
const source = join(root, "src");
const output = join(root, "dist");
const mode = process.argv[2] || "build";
const validModes = new Set(["build", "--watch", "--check-source"]);
if (!validModes.has(mode) || process.argv.length > 3) {
  console.error("Usage: node build.js [build|--watch|--check-source]");
  process.exit(2);
}

function verifyOutput() {
  if (readFileSync(join(output, "index.js"), "utf8").includes("Dynamic require of")) {
    throw new Error("Cockpit bundle requires a module that the browser cannot load");
  }
  for (const name of readdirSync(output, {recursive: true}).filter(item => item.endsWith(".css"))) {
    const path = join(output, name);
    const css = readFileSync(path, "utf8");
    for (const match of css.matchAll(/url\((?:["']?)([^"')]+)(?:["']?)\)/g)) {
      const reference = match[1];
      if (/^(?:data:|https?:|#)/.test(reference)) continue;
      const resolved = resolve(path, "..", reference.split(/[?#]/, 1)[0]);
      if (!existsSync(resolved)) throw new Error(`Cockpit CSS references missing asset ${reference}`);
    }
  }
}

function sourceCheck() {
  const packageJson = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const required = {
    "@patternfly/patternfly": "6.7.0",
    "@patternfly/react-core": "6.7.0",
    react: "19.3.1",
    "react-dom": "19.3.1",
  };
  for (const [name, version] of Object.entries(required)) {
    if (packageJson.dependencies?.[name] !== version) throw new Error(`${name} must be pinned to ${version}`);
  }
  const index = readFileSync(join(source, "index.jsx"), "utf8");
  const app = readFileSync(join(source, "app.jsx"), "utf8");
  if (!index.includes("createRoot") || !index.includes("@patternfly/patternfly/patternfly.css")) {
    throw new Error("Cockpit entry point is not a React/PatternFly entry point");
  }
  const html = readFileSync(join(source, "index.html"), "utf8");
  if (!html.includes('src="index.js"') || !html.includes('href="index.css"')) throw new Error("Cockpit page does not load its bundle");
  if (!app.includes('from "@patternfly/react-core"')) throw new Error("Cockpit application does not use PatternFly React");
  for (const forbidden of ["innerHTML", "document.querySelector", "document.createElement", "window.confirm"]) {
    if (app.includes(forbidden)) throw new Error(`Cockpit React application contains forbidden legacy DOM API: ${forbidden}`);
  }
  JSON.parse(readFileSync(join(source, "manifest.json"), "utf8"));
}

function copyAssets() {
  mkdirSync(output, {recursive: true});
  copyFileSync(join(source, "index.html"), join(output, "index.html"));
  copyFileSync(join(source, "manifest.json"), join(output, "manifest.json"));
}

async function build() {
  sourceCheck();
  let esbuild;
  let sassPlugin;
  try {
    ({default: esbuild} = await import("esbuild"));
    ({sassPlugin} = await import("esbuild-sass-plugin"));
  } catch (error) {
    throw new Error(`Cockpit build dependencies are unavailable. Run npm ci before building. ${error.message}`);
  }
  rmSync(output, {recursive: true, force: true});
  mkdirSync(output, {recursive: true});
  const options = {
    bundle: true,
    entryPoints: [join(source, "index.jsx")],
    assetNames: "assets/[name]-[hash]",
    legalComments: "external",
    loader: {
      ".js": "jsx", ".jsx": "jsx",
      ".woff": "file", ".woff2": "file", ".svg": "file",
      ".png": "file", ".jpg": "file", ".jpeg": "file",
    },
    minify: process.env.NODE_ENV === "production",
    outdir: output,
    sourcemap: process.env.NODE_ENV === "production" ? false : "linked",
    target: ["es2020"],
    plugins: [sassPlugin({loadPaths: [join(root, "node_modules")], quietDeps: true})],
  };
  if (mode === "--watch") {
    const context = await esbuild.context(options);
    await context.watch();
    copyAssets();
    console.log("Watching cockpit/src and rebuilding cockpit/dist");
    await new Promise(() => {});
  } else {
    await esbuild.build(options);
    copyAssets();
    verifyOutput();
  }
}

if (mode === "--check-source") sourceCheck();
else await build();
