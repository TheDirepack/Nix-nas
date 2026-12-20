# Architecture snapshot: later implementation changes

The [as-built model](architecture-model.md), [state-machine atlas](state-machine-model.md), their JSON companions, and the other linked views describe source revision `99143764cf65dc72121f81db666bb14649030057`. Graph counts, transitions, coverage, and source line numbers refer to that historical static reconstruction. The draft changes below have their own source and test evidence. [Architecture tracker](https://github.com/TheDirepack/Nix-nas/issues/390)

- First-run completion records evidence before publishing state and can resume without replaying provisioning. Installation-ready bootstrap requires a valid setup journal or matching enrollment records created by the offline installer. First run consumes those records before provisioning. [PR #391](https://github.com/TheDirepack/Nix-nas/pull/391)
- The unlock API uses transaction receipts to report activation and rollback outcomes. Unlock admission releases its single-flight slot idempotently. [PR #392](https://github.com/TheDirepack/Nix-nas/pull/392)
- The rollback guard checks the record, systemd timer, service, and apply invocation. State export restores originally active services after an incomplete stop. [PR #393](https://github.com/TheDirepack/Nix-nas/pull/393)
- Account recovery includes a read-only review of journaled and observed provider state. Revision-bound resumption remains open. [PR #394](https://github.com/TheDirepack/Nix-nas/pull/394)
- CI requires Gobra at qualification and enables consistency checking for the selected `nas-v2` job. The installed security findings and exact-artifact finalization remain open. [PR #395](https://github.com/TheDirepack/Nix-nas/pull/395)

The snapshot also predates later tests and documentation. Passing source-level tests or inspecting these models does not replace the installed-system, browser, recovery and hardware qualification described in [testing](testing.md) and the release checklist.
