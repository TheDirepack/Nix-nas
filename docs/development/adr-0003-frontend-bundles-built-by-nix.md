# ADR-0003: Nix builds the frontend bundles, and Git holds none

## Status

Accepted

## Context

The Cockpit page and the first-start wizard are React applications that esbuild
turns into a bundle. Git held both bundles beside their sources. Every change of
the UI or of the version had to rebuild them by hand, two branches that touched
the UI always conflicted, and a source hash, a metadata file and a CI step
existed only to find a bundle that nobody rebuilt.

The appliance never used those files. Nix already built its own bundles from the
sources and `package-lock.json`.

## Decision

- `mkFrontendBundle` in `modules/nas/internal/documentation-tools.nix` is the
  only build for the appliance. `importNpmLock` fetches each npm package with the
  hash of the lock file, and the build runs in the sandbox without network.
- `dist` is ignored by Git. `npm run build` makes it for the browser tests.
- The source hash, `build-meta.json` and the comparison in CI go away: there is
  no second copy that could differ.

A build of the same sources in the Nix sandbox and with npm on a developer host
gave the same bytes as the committed bundles.

## Consequences

- A change of the UI is a change of its sources only.
- A release archive holds no bundle. Whoever wants to look at the page without
  Nix needs Node and `npm run build`.
- The browser tests in CI test the bundle that the same job built with npm, not
  the output of Nix. Both use Node 26 and the same lock file, and the VM tests use
  the output of Nix.
