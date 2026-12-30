// Bundles the first-start wizard into dist/. Nix runs it for the appliance.

const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const SRC = path.resolve(ROOT, 'src');
const ENTRY = path.resolve(SRC, 'index.jsx');
const INDEX_HTML = path.resolve(ROOT, 'index.html');
const OUTDIR = path.resolve(ROOT, 'dist');

const MODE = process.argv[2] || 'build';
const VALID_MODES = new Set(['build', '--watch', '--check-source']);

function verifyOutput(outdir) {
  // A bundle that lost its stylesheet has no CSS to scan, so ask the page.
  const page = fs.readFileSync(path.join(outdir, 'index.html'), 'utf8');
  for (const [, reference] of page.matchAll(/(?:href|src)="(\.\/[^"]+)"/g)) {
    if (!fs.existsSync(path.join(outdir, reference))) {
      throw new Error(`Wizard page references missing asset ${reference}`);
    }
  }
  if (fs.readFileSync(path.join(outdir, 'first-start-wizard.js'), 'utf8').includes('Dynamic require of')) {
    throw new Error('Wizard bundle requires a module that the browser cannot load');
  }
  for (const name of fs.readdirSync(outdir, { recursive: true }).filter((item) => item.endsWith('.css'))) {
    const file = path.join(outdir, name);
    const css = fs.readFileSync(file, 'utf8');
    for (const match of css.matchAll(/url\((?:["']?)([^"')]+)(?:["']?)\)/g)) {
      const reference = match[1];
      if (/^(?:data:|https?:|#)/.test(reference)) continue;
      const resolved = path.resolve(file, '..', reference.split(/[?#]/, 1)[0]);
      if (!fs.existsSync(resolved)) throw new Error(`Wizard CSS references missing asset ${reference}`);
    }
  }
}

function sourceCheck() {
  const packageJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const required = {
    '@patternfly/patternfly': '6.7.0',
    '@patternfly/react-core': '6.7.0',
    react: '19.3.1',
    'react-dom': '19.3.1',
  };
  for (const [name, version] of Object.entries(required)) {
    if (packageJson.dependencies?.[name] !== version) throw new Error(`${name} must be pinned to ${version}`);
  }
  const index = fs.readFileSync(path.join(SRC, 'index.jsx'), 'utf8');
  if (!index.includes('createRoot') || !index.includes('@patternfly/patternfly/patternfly.css')) {
    throw new Error('Wizard entry point is not a React/PatternFly entry point');
  }
  // The Wizard of @patternfly/react-core builds its steps from WizardStep
  // children. Only the deprecated one takes a steps array.
  if (index.includes('steps={[')) throw new Error('Wizard entry point uses the unsupported steps-array prop');
  if (!index.includes('<WizardStep')) throw new Error('Wizard entry point does not declare WizardStep children');
}

function esbuildOptions() {
  return {
    entryPoints: [ENTRY],
    bundle: true,
    minify: true,
    platform: 'browser',
    target: 'es2020',
    outdir: OUTDIR,
    entryNames: 'first-start-wizard',
    assetNames: 'assets/[name]-[hash]',
    loader: {
      '.jsx': 'jsx',
      '.woff': 'file', '.woff2': 'file', '.svg': 'file',
      '.png': 'file', '.jpg': 'file', '.jpeg': 'file',
    },
    jsx: 'automatic',
    logLevel: 'info',
  };
}

function loadEsbuild() {
  try {
    return require('esbuild');
  } catch (error) {
    throw new Error(`Wizard build dependencies are unavailable. Run npm ci before building. ${error.message}`);
  }
}

function copyAssets() {
  fs.mkdirSync(OUTDIR, { recursive: true });
  fs.copyFileSync(INDEX_HTML, path.join(OUTDIR, 'index.html'));
}

async function build() {
  sourceCheck();
  const esbuild = loadEsbuild();
  fs.rmSync(OUTDIR, { recursive: true, force: true });
  fs.mkdirSync(OUTDIR, { recursive: true });
  if (MODE === '--watch') {
    const context = await esbuild.context(esbuildOptions());
    await context.watch();
    copyAssets();
    console.log('Watching setup/first-start-wizard/src and rebuilding dist/');
    await new Promise(() => {});
    return;
  }
  await esbuild.build(esbuildOptions());
  copyAssets();
  verifyOutput(OUTDIR);
}

async function main() {
  if (!VALID_MODES.has(MODE) || process.argv.length > 3) {
    console.error('Usage: node build.js [build|--watch|--check-source]');
    process.exit(2);
  }
  try {
    if (MODE === '--check-source') sourceCheck();
    else await build();
  } catch (err) {
    console.error(`first-start-wizard: ${err.message}`);
    process.exit(1);
  }
}

// The tests load the output check without building.
if (require.main === module) main();
module.exports = { verifyOutput };
