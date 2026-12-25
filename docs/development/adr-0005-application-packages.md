# ADR-0005: Packages and names of the application control plane

## Status

Accepted

## Context

`nas-v2` was one `package main` with about 24,000 lines. Every function could
reach every other one, so nothing showed which code decides, which code acts, and
which code owns a file on disk. Gobra reads a whole package and failed on this one,
so only one of its files had a proof. The names of the packages around it carried
the version of the interface (`v2spec`, `v2store`), although the version says
nothing about what a package does.

## Decision

**A command parses its arguments.** `go/cmd/nas-v2` holds the arguments, the exit
status and the output of each command. All else is in `go/internal`.

**A package has one subject.** A boundary follows from what a part persists or
which native tool it serves, not from its length. The packages form layers, and a
package imports only from the layers before its own:

| Layer | Packages | Holds |
|---|---|---|
| Rules | `*rule` | pure decisions with a proof; no effects |
| Foundations | `appspec`, `desiredstate`, `compiler`, `appmodel`, `appsource`, `unittext`, `unitplan`, `generation`, `rootedfs`, `statefile`, `nativetool`, `readiness` | documents, their compiled form, files, generations, the start of native programs |
| Adapters | `podman`, `systemd`, `libvirt`, `firewalld`, `nmstate`, `caddy`, `authentik`, `platform`, `storage` | one native tool each |
| Workflows | `appbackup`, `projection`, `reconcile`, `guard`, `history`, `editor`, `apply`, `control` | one operation each, in this order |

Foundations import each other. An adapter knows no other adapter. A workflow uses
only the workflows before it. No package imports a command.
`scripts/check-architecture-boundary.py` enforces this and holds the list.

**A name says the subject, without a version.** The version is data: `apiVersion`
of a document, `schemaVersion` of a state file, the digest of the schema that the
build pins. The name of the binary, its command line, `NAS_V2_*`, `nas-v2-*` units
and the paths on disk are contracts with Nix, systemd and the operator. They stay.

**A decision about authority is a rule.** When code decides what a unit of root
runs, which path or unit an application may name, which revision is published, or
when a change is rolled back, the decision is a function of facts in a rule package
with a proof and a negative control. The workflow gathers the facts and acts.

**A small part is a file, not a package.** A new package needs one of these reasons:
several packages use it and none of them can own it, it adapts one native tool, or
it is a proof that Gobra cannot make where the code is used. Related rules share a
package: `applyrule` holds the decisions of an apply from the accepted edit to the
rollback. A proof is cached for each package, so rules stay out of the workflows,
where each unrelated change would repeat them.

## Consequences

- The verifier reads small packages. What stays unproved is listed in
  [Gobra requirements](gobra-requirements.md).
- A type that two adapters need goes into a foundation. Two adapters that need each
  other are one adapter, or the workflow joins their results: `projection` is that
  place for the files of a generation.
- A new runtime or tool is a new adapter and one call in `projection`.
- A new package needs a place in the layers and a coverage floor in
  `scripts/go-coverage.py`, or a proof if it holds rules; the checks fail without them.
- Packages that already say what they do (`nassetup`, `cockpitapi`, `osupdate`)
  keep their names. The layers cover only the packages above and the rules.
