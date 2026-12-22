# Nix-NAS state-machine atlas

**Code baseline:** [`99143764cf65dc72121f81db666bb14649030057`](https://github.com/TheDirepack/Nix-nas/tree/99143764cf65dc72121f81db666bb14649030057), `VERSION=0.1.26`. Source-derived; existing design documentation was not evidence. Companion: [architecture model](architecture-model.md) and [machine-readable model](state-machine-model.json).

**Inventory:** 72 graphs; 11 explicit named-state/phase/policy models, 59 implicit machines, 2 computed classifiers (not state machines); 764 edges; 60 inter-machine relationships.

## Reading the graphs

- **Explicit:** actual state/handle/phase/mode vocabulary; some are policy selectors or checkpoints rather than independent runtime automata. Read each subtype.
- **Implicit:** reconstructed lifecycle, protocol, transaction, reconciliation, or asynchronous behavior; descriptive inferred states are not asserted to exist in code.
- **Derived:** observation/classification only; do not treat as a mutable lifecycle.
- Blue states are code identifiers/literals; gray states are inferred abstractions; amber states are derived labels. The incoming START arrow indicates the depicted entry, not a universal reset. Edge numbers resolve to anchors immediately below each graph. Self-edges capture retries or idempotence. Lack of an outgoing edge means the modeled path ends, not necessarily that resources disappear.
- Scope: first-party code and its integration with native components; not an exhaustive reconstruction of systemd, Authentik, ZFS, the kernel, or other dependency internals. Includes service lifecycle, failure and recovery, not each ordinary local Boolean branch.

## Cross-machine relationships

This is an interaction map, **not** one giant state machine. Arrows are requests, dependencies, observations or handoffs, not state transitions. Each domain has its own state owners.

```mermaid
flowchart TB
    subgraph domain0["Secrets / boot"]
        SEC_01["SEC-01 · EXPLICIT · Secret tree swap"]
        SEC_02["SEC-02 · IMPLICIT · Secret activation and service verification"]
        SEC_03["SEC-03 · IMPLICIT · Runtime secret stop / lock"]
        SEC_04["SEC-04 · IMPLICIT · Unlock request throttle"]
        SEC_05["SEC-05 · IMPLICIT · Browser unlock operation"]
        SEC_06["SEC-06 · IMPLICIT · Caddy exposure selection"]
        SEC_07["SEC-07 · IMPLICIT · Encrypted ZFS mount/key lifecycle"]
        SEC_08["SEC-08 · IMPLICIT · Encrypted ZFS root creation"]
        SEC_09["SEC-09 · IMPLICIT · Boot-side identity authority selection"]
        SEC_10["SEC-10 · IMPLICIT · Unlock socket admission"]
    end
    subgraph domain1["Setup"]
        SET_01["SET-01 · EXPLICIT · First-run execution"]
        SET_04["SET-04 · EXPLICIT · First-start detached job"]
        SET_05["SET-05 · DERIVED (not FSM) · First-start readiness"]
        SET_06["SET-06 · IMPLICIT · Storage provisioning"]
        SET_07["SET-07 · IMPLICIT · KeePass database provisioning"]
        SET_08["SET-08 · IMPLICIT · Setup capability lifecycle"]
        SET_09["SET-09 · IMPLICIT · First-run recovery admission"]
        SET_10["SET-10 · IMPLICIT · First-run durable completion recovery"]
    end
    subgraph domain2["Setup / identity"]
        SET_02["SET-02 · EXPLICIT · Operation journal"]
        SET_03["SET-03 · EXPLICIT · Journaled step"]
    end
    subgraph domain3["Operations"]
        OPS_01["OPS-01 · IMPLICIT · Appliance operation coordination"]
        OPS_02["OPS-02 · EXPLICIT · Rollback guard"]
        OPS_03["OPS-03 · IMPLICIT · NixOS update activation"]
    end
    subgraph domain4["Managed services"]
        V2_01["V2-01 · IMPLICIT · Desired-state editor and revision admission"]
        V2_02["V2-02 · EXPLICIT · Managed service desired mode"]
        V2_03["V2-03 · IMPLICIT · Reconciliation queue"]
        V2_04["V2-04 · IMPLICIT · Guarded desired-to-runtime apply"]
        V2_05["V2-05 · IMPLICIT · Desired Git history"]
        V2_06["V2-06 · IMPLICIT · Generation publication"]
        V2_07["V2-07 · EXPLICIT · Projection file bundle"]
        V2_08["V2-08 · IMPLICIT · Systemd / Quadlet native apply"]
        V2_09["V2-09 · IMPLICIT · Expected inactive workload recovery"]
        V2_10["V2-10 · IMPLICIT · Native nmstate network projection"]
        V2_12["V2-12 · IMPLICIT · On-demand daemon activation"]
        V2_13["V2-13 · IMPLICIT · Scheduled managed job"]
        V2_14["V2-14 · IMPLICIT · Session container instance"]
        V2_15["V2-15 · IMPLICIT · Readiness gate polling"]
        V2_16["V2-16 · DERIVED (not FSM) · Managed service runtime display"]
        V2_17["V2-17 · IMPLICIT · Native firewalld policy projection"]
        V2_18["V2-18 · IMPLICIT · Managed VM native lifecycle"]
        V2_19["V2-19 · IMPLICIT · One-shot desired-state seed"]
    end
    subgraph domain5["Managed services / identity"]
        V2_11["V2-11 · IMPLICIT · Authentik blueprint convergence"]
    end
    subgraph domain6["Identity"]
        ID_01["ID-01 · IMPLICIT · Account plan apply and cancellation"]
        ID_02["ID-02 · EXPLICIT · Syncthing ownership reconciliation"]
        ID_03["ID-03 · IMPLICIT · Identity HTTP calls"]
        ID_04["ID-04 · IMPLICIT · Identity mutation approval"]
        ID_05["ID-05 · IMPLICIT · Authentik proxy/application apply"]
        ID_06["ID-06 · IMPLICIT · Runtime identity token handoff"]
    end
    subgraph domain7["Data / maintenance"]
        DATA_01["DATA-01 · EXPLICIT · Mutable state restore"]
        DATA_02["DATA-02 · IMPLICIT · Mutable state bundle export"]
        DATA_03["DATA-03 · IMPLICIT · Backup staging and cleanup"]
        DATA_04["DATA-04 · IMPLICIT · Backup / restore verification run evidence"]
        DATA_05["DATA-05 · IMPLICIT · Isolated backup restore verification"]
        DATA_06["DATA-06 · IMPLICIT · Archive extraction transaction"]
        DATA_07["DATA-07 · IMPLICIT · State authority path replacement"]
    end
    subgraph domain8["Low-level protocols"]
        RES_01["RES-01 · IMPLICIT · Secret memory holder lifetime"]
        RES_02["RES-02 · IMPLICIT · KeePass session credential lifetime"]
        RES_03["RES-03 · IMPLICIT · Privileged subprocess termination"]
        ID_09["ID-09 · IMPLICIT · Identity approval read consumption"]
    end
    subgraph domain9["User interface"]
        UI_01["UI-01 · IMPLICIT · Setup plan and review refresh"]
        UI_02["UI-02 · IMPLICIT · First-start job submission / polling / reboot"]
        UI_03["UI-03 · IMPLICIT · Browser unlock display"]
        UI_04["UI-04 · IMPLICIT · Cockpit overview fetch"]
        UI_05["UI-05 · IMPLICIT · Cockpit mutation request"]
        UI_06["UI-06 · EXPLICIT · Cockpit editor view mode"]
        UI_07["UI-07 · IMPLICIT · Cockpit editor load/save"]
        UI_08["UI-08 · IMPLICIT · Wizard navigation"]
        UI_09["UI-09 · IMPLICIT · Privileged action confirmation"]
        UI_10["UI-10 · IMPLICIT · Update/source action confirmation"]
        UI_11["UI-11 · IMPLICIT · Storage-plan form request"]
    end
    subgraph domain10["Identity / setup"]
        ID_07["ID-07 · IMPLICIT · Boot identity database regeneration"]
        ID_08["ID-08 · IMPLICIT · Bootstrap authority retirement"]
    end
    UI_02 -->|R1| SET_04
    UI_02 -->|R2| SET_08
    UI_01 -->|R3| SET_05
    UI_11 -->|R4| SET_05
    SET_04 -->|R5| SET_01
    SET_01 -->|R6| SET_02
    SET_01 -->|R7| SET_03
    SET_01 -->|R8| SET_06
    SET_01 -->|R9| SET_07
    SET_01 -->|R10| ID_07
    SET_01 -->|R11| ID_06
    SET_01 -->|R12| ID_08
    SET_01 -->|R13| SEC_02
    SET_01 -->|R14| ID_01
    SET_01 -->|R15| ID_02
    SET_06 -->|R16| SEC_08
    SEC_02 -->|R17| SEC_01
    SEC_02 -->|R18| SEC_09
    SEC_05 -->|R19| SEC_04
    SEC_05 -->|R20| SEC_02
    SEC_05 -->|R21| SEC_09
    SEC_06 -->|R22| V2_04
    SEC_06 -->|R23| SET_01
    SEC_03 -->|R24| SEC_06
    UI_03 -->|R25| SEC_05
    UI_07 -->|R26| V2_01
    V2_01 -->|R27| V2_02
    V2_01 -->|R28| V2_03
    V2_03 -->|R29| V2_04
    V2_04 -->|R30| OPS_02
    OPS_02 -->|R31| V2_05
    V2_04 -->|R32| V2_05
    V2_04 -->|R33| V2_06
    V2_06 -->|R34| V2_07
    V2_04 -->|R35| V2_10
    V2_04 -->|R36| V2_17
    V2_04 -->|R37| V2_08
    V2_08 -->|R38| V2_09
    V2_06 -->|R39| V2_11
    V2_12 -->|R40| V2_15
    V2_08 -->|R41| V2_14
    V2_08 -->|R42| V2_15
    V2_19 -->|R43| V2_01
    ID_01 -->|R44| SET_02
    ID_01 -->|R45| SET_03
    ID_06 -->|R46| SEC_02
    ID_08 -->|R47| SEC_02
    DATA_01 -->|R48| DATA_02
    DATA_01 -->|R49| DATA_07
    DATA_05 -->|R50| DATA_04
    DATA_03 -->|R51| DATA_04
    OPS_03 -->|R52| DATA_02
    OPS_03 -->|R53| DATA_01
    UI_10 -->|R54| OPS_03
    ID_09 -->|R55| ID_04
    RES_02 -->|R56| RES_01
    SET_09 -->|R57| SET_02
    SET_09 -->|R58| SET_01
    SET_10 -->|R59| SET_02
    SET_01 -->|R60| SET_10
```

### Interaction evidence

- R1: **UI-02 → SET-04** — requests/observes: submit first-start and poll authorized job. [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:214`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L214)
- R2: **UI-02 → SET-08** — authorization: uses capability for job polling. [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:177`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L177)
- R3: **UI-01 → SET-05** — observes: refresh plan status. [`setup/first-run-wizard/src/index.jsx:77`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L77)
- R4: **UI-11 → SET-05** — updates input: write reviewed storage plan. [`setup/first-run-wizard/src/steps/StoragePlanForm.jsx:29`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/StoragePlanForm.jsx#L29)
- R5: **SET-04 → SET-01** — starts workflow: worker RunFirstRun. [`go/internal/nassetup/job.go:223`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/job.go#L223)
- R6: **SET-01 → SET-02** — journals: open operation journal. [`go/internal/nassetup/firstrun.go:322`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L322)
- R7: **SET-01 → SET-03** — journals: stage records. [`go/internal/nassetup/firstrun.go:42`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L42)
- R8: **SET-01 → SET-06** — calls: storage stage. [`go/internal/nassetup/firstrun.go:463`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L463)
- R9: **SET-01 → SET-07** — calls: database verify/create. [`go/internal/nassetup/firstrun.go:418`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L418)
- R10: **SET-01 → ID-07** — calls: regenerate boot identity DBs. [`go/internal/nassetup/firstrun.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L491)
- R11: **SET-01 → ID-06** — calls: runtime token phase. [`go/internal/nassetup/firstrun.go:546`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L546)
- R12: **SET-01 → ID-08** — calls: retire old authority. [`go/internal/nassetup/firstrun.go:565`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L565)
- R13: **SET-01 → SEC-02** — calls: activate protected identity. [`go/internal/nassetup/firstrun.go:513`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L513)
- R14: **SET-01 → ID-01** — calls: account plan stage. [`go/internal/nassetup/firstrun.go:553`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L553)
- R15: **SET-01 → ID-02** — calls: sync Syncthing stage. [`go/internal/nassetup/firstrun.go:600`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L600)
- R16: **SET-06 → SEC-08** — calls: encrypted dataset creation. [`go/cmd/nas-setup-storage/main.go:368`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L368)
- R17: **SEC-02 → SEC-01** — uses transaction: Swap/Commit staged secret tree. [`go/internal/nassecrets/activate.go:531`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L531)
- R18: **SEC-02 → SEC-09** — updates authority: link permanent overlay. [`go/internal/nassecrets/activate.go:1250`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L1250)
- R19: **SEC-05 → SEC-04** — admission gate: single flight and backoff. [`go/internal/unlockapi/server.go:490`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L490)
- R20: **SEC-05 → SEC-02** — calls: nas-secrets activate-stdin. [`go/internal/unlockapi/server.go:160`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L160)
- R21: **SEC-05 → SEC-09** — recovery: restore locked identity on unsuccessful activation. [`go/internal/unlockapi/server.go:507`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L507)
- R22: **SEC-06 → V2-04** — calls: reconcile before full route selection. [`modules/nas/config/caddy-bootstrap.nix:357`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L357)
- R23: **SEC-06 → SET-01** — observes marker: setup complete file prerequisite. [`modules/nas/config/caddy-bootstrap.nix:347`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L347)
- R24: **SEC-03 → SEC-06** — triggers: remove ready before stopping stack. [`go/internal/nassecrets/commands.go:400`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/commands.go#L400)
- R25: **UI-03 → SEC-05** — requests: unlock activate POST. [`web/unlock/unlock.js:56`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L56)
- R26: **UI-07 → V2-01** — requests: editor load/save delegates to backend. [`cockpit/src/pages/services-page.jsx:48`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L48)
- R27: **V2-01 → V2-02** — changes policy: applyModeToYAML called in editor. [`go/cmd/nas-v2/editor.go:154`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L154)
- R28: **V2-01 → V2-03** — notifies: desired file change watch. [`modules/nas/config/managed-services-transactions.nix:192`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L192)
- R29: **V2-03 → V2-04** — starts: pending path triggers reconcile. [`modules/nas/config/managed-services-transactions.nix:198`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L198)
- R30: **V2-04 → OPS-02** — arms/cancels: rollback guard before compilation. [`modules/nas/config/managed-services-transactions.nix:216`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L216)
- R31: **OPS-02 → V2-05** — compensation: failure hook restore-applied. [`modules/nas/config/managed-services-transactions.nix:93`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L93)
- R32: **V2-04 → V2-05** — commits: mark applied exact compiled revision. [`modules/nas/config/managed-services-transactions.nix:278`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L278)
- R33: **V2-04 → V2-06** — calls: publish generation. [`go/cmd/nas-v2/apply.go:512`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L512)
- R34: **V2-06 → V2-07** — calls: apply candidate file bundle. [`go/cmd/nas-v2/apply.go:442`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L442)
- R35: **V2-04 → V2-10** — calls: optional native network reconcile. [`modules/nas/config/managed-services-transactions.nix:260`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L260)
- R36: **V2-04 → V2-17** — calls: optional firewall reconcile. [`modules/nas/config/managed-services-transactions.nix:263`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L263)
- R37: **V2-04 → V2-08** — calls: native systemd reconcile. [`modules/nas/config/managed-services-transactions.nix:265`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L265)
- R38: **V2-08 → V2-09** — postcommit: expected inactive recovery queue. [`go/cmd/nas-v2/systemd_reconcile.go:761`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L761)
- R39: **V2-06 → V2-11** — observes: blueprint picks selected generation. [`modules/nas/config/managed-services-authentik-blueprint.nix:37`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L37)
- R40: **V2-12 → V2-15** — requires: proxy depends on readiness gate. [`go/cmd/nas-v2/activation.go:130`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L130)
- R41: **V2-08 → V2-14** — may disrupt: rollback cannot recreate sessions. [`go/cmd/nas-v2/systemd_reconcile.go:888`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L888)
- R42: **V2-08 → V2-15** — runs gate: restart configured readiness units. [`go/cmd/nas-v2/systemd_reconcile.go:738`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L738)
- R43: **V2-19 → V2-01** — initializes authority: seed replaces exact stub. [`go/cmd/nas-v2/bootstrap.go:163`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L163)
- R44: **ID-01 → SET-02** — uses journal: account operation fingerprint. [`go/internal/identity/accounts.go:241`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L241)
- R45: **ID-01 → SET-03** — uses journal steps: account step start. [`go/internal/identity/accounts.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L491)
- R46: **ID-06 → SEC-02** — calls: activate token changes. [`go/internal/nassetup/bootstrap.go:245`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L245)
- R47: **ID-08 → SEC-02** — calls: reactivation after retirement. [`go/internal/nassetup/bootstrap.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L167)
- R48: **DATA-01 → DATA-02** — calls: capture rollback bundle before mutate. [`go/internal/nasstate/restore_flow.go:196`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L196)
- R49: **DATA-01 → DATA-07** — uses: apply extracted authorities (replace path). [`go/internal/nasstate/restore_flow.go:223`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L223)
- R50: **DATA-05 → DATA-04** — records outcome: restore-verify recording hook. [`modules/nas/config/storage-monitoring.nix:290`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L290)
- R51: **DATA-03 → DATA-04** — records outcome: backup recording hook. [`modules/nas/config/storage-monitoring.nix:237`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L237)
- R52: **OPS-03 → DATA-02** — calls: preactivation state snapshot export. [`scripts/update-nas.sh:527`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L527)
- R53: **OPS-03 → DATA-01** — compensates: restore mutable snapshot after activation failure. [`scripts/update-nas.sh:535`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L535)
- R54: **UI-10 → OPS-03** — requests: update control mutation. [`cockpit/src/pages/source-page.jsx:58`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/source-page.jsx#L58)
- R55: **ID-09 → ID-04** — creates: spent read grants one-shot approval. [`go/internal/identityplan/approval.go:162`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan/approval.go#L162)
- R56: **RES-02 → RES-01** — owns credential: close destroys password. [`go/internal/keepass/keepass.go:306`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/keepass/keepass.go#L306)
- R57: **SET-09 → SET-02** — writes: acknowledge or complete verified recovery step. [`go/internal/nassetup/journal.go:493`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L493)
- R58: **SET-09 → SET-01** — admits: resume typed execution after journal open. [`go/internal/nassetup/firstrun.go:345`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L345)
- R59: **SET-10 → SET-02** — repairs: complete interrupted journal without replaying setup. [`go/internal/nassetup/journal.go:681`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L681)
- R60: **SET-01 → SET-10** — hands off: final durable completion stage. [`go/internal/nassetup/firstrun.go:768`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L768)

## Graph index

### Secrets / boot

- [SEC-01 — Secret tree swap](#sec-01-secret-tree-swap) — EXPLICIT: typestate + explicit phase enum
- [SEC-02 — Secret activation and service verification](#sec-02-secret-activation-and-service-verification) — IMPLICIT: transaction orchestration
- [SEC-03 — Runtime secret stop / lock](#sec-03-runtime-secret-stop--lock) — IMPLICIT: marker and consumer lifecycle
- [SEC-04 — Unlock request throttle](#sec-04-unlock-request-throttle) — IMPLICIT: single-flight + timed backoff
- [SEC-05 — Browser unlock operation](#sec-05-browser-unlock-operation) — IMPLICIT: authorized request lifecycle
- [SEC-06 — Caddy exposure selection](#sec-06-caddy-exposure-selection) — IMPLICIT: distributed marker/revision-gated routing
- [SEC-07 — Encrypted ZFS mount/key lifecycle](#sec-07-encrypted-zfs-mountkey-lifecycle) — IMPLICIT: native resource lifecycle
- [SEC-08 — Encrypted ZFS root creation](#sec-08-encrypted-zfs-root-creation) — IMPLICIT: compensating resource transaction
- [SEC-09 — Boot-side identity authority selection](#sec-09-boot-side-identity-authority-selection) — IMPLICIT: distributed marker-driven credential lifecycle
- [SEC-10 — Unlock socket admission](#sec-10-unlock-socket-admission) — IMPLICIT: bounded native connection lifecycle

### Setup

- [SET-01 — First-run execution](#set-01-first-run-execution) — EXPLICIT: typestate workflow
- [SET-04 — First-start detached job](#set-04-first-start-detached-job) — EXPLICIT: persisted job status + synthetic projection
- [SET-05 — First-start readiness](#set-05-first-start-readiness) — DERIVED (not FSM): computed status classifier
- [SET-06 — Storage provisioning](#set-06-storage-provisioning) — IMPLICIT: irreversible guarded workflow
- [SET-07 — KeePass database provisioning](#set-07-keepass-database-provisioning) — IMPLICIT: guarded resource workflow
- [SET-08 — Setup capability lifecycle](#set-08-setup-capability-lifecycle) — IMPLICIT: persistent security protocol
- [SET-09 — First-run recovery admission](#set-09-first-run-recovery-admission) — IMPLICIT: implicit guarded recovery protocol
- [SET-10 — First-run durable completion recovery](#set-10-first-run-durable-completion-recovery) — IMPLICIT: implicit multi-authority crash recovery protocol

### Setup / identity

- [SET-02 — Operation journal](#set-02-operation-journal) — EXPLICIT: persisted named status protocol
- [SET-03 — Journaled step](#set-03-journaled-step) — EXPLICIT: persisted named status protocol

### Operations

- [OPS-01 — Appliance operation coordination](#ops-01-appliance-operation-coordination) — IMPLICIT: lock + delegated capability lifecycle
- [OPS-02 — Rollback guard](#ops-02-rollback-guard) — EXPLICIT: persisted named state protocol
- [OPS-03 — NixOS update activation](#ops-03-nixos-update-activation) — IMPLICIT: compensating shell deployment transaction

### Managed services

- [V2-01 — Desired-state editor and revision admission](#v2-01-desired-state-editor-and-revision-admission) — IMPLICIT: optimistic concurrency workflow
- [V2-02 — Managed service desired mode](#v2-02-managed-service-desired-mode) — EXPLICIT: explicit policy state (not runtime FSM)
- [V2-03 — Reconciliation queue](#v2-03-reconciliation-queue) — IMPLICIT: level-triggered distributed controller
- [V2-04 — Guarded desired-to-runtime apply](#v2-04-guarded-desired-to-runtime-apply) — IMPLICIT: distributed compensating transaction
- [V2-05 — Desired Git history](#v2-05-desired-git-history) — IMPLICIT: persistent revision protocol
- [V2-06 — Generation publication](#v2-06-generation-publication) — IMPLICIT: immutable artifact lifecycle
- [V2-07 — Projection file bundle](#v2-07-projection-file-bundle) — EXPLICIT: explicit phase labels + implicit entry transitions
- [V2-08 — Systemd / Quadlet native apply](#v2-08-systemd--quadlet-native-apply) — IMPLICIT: compensating native transaction
- [V2-09 — Expected inactive workload recovery](#v2-09-expected-inactive-workload-recovery) — IMPLICIT: bounded asynchronous recovery controller
- [V2-10 — Native nmstate network projection](#v2-10-native-nmstate-network-projection) — IMPLICIT: native reconciliation workflow
- [V2-12 — On-demand daemon activation](#v2-12-on-demand-daemon-activation) — IMPLICIT: systemd/socket lifecycle (native delegated)
- [V2-13 — Scheduled managed job](#v2-13-scheduled-managed-job) — IMPLICIT: systemd timer and oneshot lifecycle (native delegated)
- [V2-14 — Session container instance](#v2-14-session-container-instance) — IMPLICIT: native transient resource lifecycle
- [V2-15 — Readiness gate polling](#v2-15-readiness-gate-polling) — IMPLICIT: bounded retry workflow
- [V2-16 — Managed service runtime display](#v2-16-managed-service-runtime-display) — DERIVED (not FSM): computed native status classifier
- [V2-17 — Native firewalld policy projection](#v2-17-native-firewalld-policy-projection) — IMPLICIT: native reconciliation workflow
- [V2-18 — Managed VM native lifecycle](#v2-18-managed-vm-native-lifecycle) — IMPLICIT: native delegated lifecycle
- [V2-19 — One-shot desired-state seed](#v2-19-one-shot-desired-state-seed) — IMPLICIT: marker-gated authority initialization

### Managed services / identity

- [V2-11 — Authentik blueprint convergence](#v2-11-authentik-blueprint-convergence) — IMPLICIT: bounded persistent reconciliation

### Identity

- [ID-01 — Account plan apply and cancellation](#id-01-account-plan-apply-and-cancellation) — IMPLICIT: journaled non-atomic reconciliation
- [ID-02 — Syncthing ownership reconciliation](#id-02-syncthing-ownership-reconciliation) — EXPLICIT: persisted explicit phase machine
- [ID-03 — Identity HTTP calls](#id-03-identity-http-calls) — IMPLICIT: read-retry / mutation ambiguity protocol
- [ID-04 — Identity mutation approval](#id-04-identity-mutation-approval) — IMPLICIT: single-use authorization object
- [ID-05 — Authentik proxy/application apply](#id-05-authentik-proxyapplication-apply) — IMPLICIT: compensating remote transaction
- [ID-06 — Runtime identity token handoff](#id-06-runtime-identity-token-handoff) — IMPLICIT: multi-authority credential workflow

### Data / maintenance

- [DATA-01 — Mutable state restore](#data-01-mutable-state-restore) — EXPLICIT: persistent named transaction journal
- [DATA-02 — Mutable state bundle export](#data-02-mutable-state-bundle-export) — IMPLICIT: quiesce / publish / restore consumers
- [DATA-03 — Backup staging and cleanup](#data-03-backup-staging-and-cleanup) — IMPLICIT: durable resource-obligation controller
- [DATA-04 — Backup / restore verification run evidence](#data-04-backup--restore-verification-run-evidence) — IMPLICIT: durable attempt/result protocol
- [DATA-05 — Isolated backup restore verification](#data-05-isolated-backup-restore-verification) — IMPLICIT: bounded job workflow
- [DATA-06 — Archive extraction transaction](#data-06-archive-extraction-transaction) — IMPLICIT: resource acquisition / compensation
- [DATA-07 — State authority path replacement](#data-07-state-authority-path-replacement) — IMPLICIT: local compensating file transaction

### Low-level protocols

- [RES-01 — Secret memory holder lifetime](#res-01-secret-memory-holder-lifetime) — IMPLICIT: shared resource lifecycle
- [RES-02 — KeePass session credential lifetime](#res-02-keepass-session-credential-lifetime) — IMPLICIT: resource lifecycle
- [RES-03 — Privileged subprocess termination](#res-03-privileged-subprocess-termination) — IMPLICIT: delegated process lifetime
- [ID-09 — Identity approval read consumption](#id-09-identity-approval-read-consumption) — IMPLICIT: single-use authorization source

### User interface

- [UI-01 — Setup plan and review refresh](#ui-01-setup-plan-and-review-refresh) — IMPLICIT: client async lifecycle
- [UI-02 — First-start job submission / polling / reboot](#ui-02-first-start-job-submission--polling--reboot) — IMPLICIT: client async lifecycle
- [UI-03 — Browser unlock display](#ui-03-browser-unlock-display) — IMPLICIT: client request lifecycle
- [UI-04 — Cockpit overview fetch](#ui-04-cockpit-overview-fetch) — IMPLICIT: client async lifecycle
- [UI-05 — Cockpit mutation request](#ui-05-cockpit-mutation-request) — IMPLICIT: client async lifecycle
- [UI-06 — Cockpit editor view mode](#ui-06-cockpit-editor-view-mode) — EXPLICIT: explicit UI mode switch
- [UI-07 — Cockpit editor load/save](#ui-07-cockpit-editor-loadsave) — IMPLICIT: client optimistic edit workflow
- [UI-08 — Wizard navigation](#ui-08-wizard-navigation) — IMPLICIT: library-delegated UI navigation
- [UI-09 — Privileged action confirmation](#ui-09-privileged-action-confirmation) — IMPLICIT: client modal workflow
- [UI-10 — Update/source action confirmation](#ui-10-updatesource-action-confirmation) — IMPLICIT: client inline decision workflow
- [UI-11 — Storage-plan form request](#ui-11-storage-plan-form-request) — IMPLICIT: client async lifecycle

### Identity / setup

- [ID-07 — Boot identity database regeneration](#id-07-boot-identity-database-regeneration) — IMPLICIT: destructive recovery-gated workflow
- [ID-08 — Bootstrap authority retirement](#id-08-bootstrap-authority-retirement) — IMPLICIT: irreversible credential/identity workflow

## SEC-01 Secret tree swap

**EXPLICIT — typestate + explicit phase enum**

- **State owner:** `txn.Staged / txn.Swapped / txn.Committed`
- **Representation:** core.phase; PhaseInitialized through PhaseRollbackIncomplete; handles carry linear-use flag
- **Semantics:** This is the actual phase enum. Swap only accepts Staged; Commit only accepts Swapped. Abort can run before or after swap; rollback failure retains evidence. Commit cleanup failure is not rollback; new root is authoritative.

```mermaid
flowchart TD
    start((START))
    n0["PhaseInitialized"]
    n1["PhaseObserving"]
    n2["PhaseStopping"]
    n3["PhaseStopped"]
    n4["PhaseOldMoved"]
    n5["PhaseNewInstalled"]
    n6["PhaseCommitting"]
    n7["PhaseCommitted"]
    n8["PhaseCommitCleanupFailed"]
    n9["Abort recovery (conceptual)"]
    n10["PhaseRolledBack"]
    n11["PhaseRollbackIncomplete"]
    start --> n0
    n0 -->|"E1: Swap begins"| n1
    n1 -->|"E2: prior activity observed"| n2
    n2 -->|"E3: protected consumers stopped"| n3
    n3 -->|"E4: move previous root if present; advance phase"| n4
    n4 -->|"E5: staged tree installed"| n5
    n5 -->|"E6: Commit consumes Swapped"| n6
    n6 -->|"E7: cleanup succeeds"| n7
    n6 -->|"E8: cleanup error; do not abort"| n8
    n0 -->|"E9: Abort or preparation failure"| n9
    n1 -->|"E10: Swap fails; caller aborts"| n9
    n2 -->|"E11: Swap fails; caller aborts"| n9
    n3 -->|"E12: Swap fails; caller aborts"| n9
    n4 -->|"E13: Swap fails; caller aborts"| n9
    n5 -->|"E14: activation fails before commit"| n9
    n9 -->|"E15: pre/post swap restoration succeeds"| n10
    n9 -->|"E16: restoration fails; exit 125"| n11
    n5 -->|"E17: Swap postcondition fails before Swapped returned (abort Staged)"| n9
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n10,n11 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n9 inferred
```

**Transition evidence**

- E1 — Swap begins: [`go/internal/txn/txn.go:577`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L577)
- E2 — prior activity observed: [`go/internal/txn/txn.go:585`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L585)
- E3 — protected consumers stopped: [`go/internal/txn/txn.go:592`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L592)
- E4 — move previous root if present; advance phase: [`go/internal/txn/txn.go:602`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L602)
- E5 — staged tree installed: [`go/internal/txn/txn.go:617`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L617)
- E6 — Commit consumes Swapped: [`go/internal/txn/txn.go:872`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L872)
- E7 — cleanup succeeds: [`go/internal/txn/txn.go:885`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L885)
- E8 — cleanup error; do not abort: [`go/internal/txn/txn.go:874`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L874)
- E9 — Abort or preparation failure: [`go/internal/txn/txn.go:789`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L789)
- E10 — Swap fails; caller aborts: [`go/internal/nassecrets/activate.go:521`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L521)
- E11 — Swap fails; caller aborts: [`go/internal/nassecrets/activate.go:521`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L521)
- E12 — Swap fails; caller aborts: [`go/internal/nassecrets/activate.go:521`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L521)
- E13 — Swap fails; caller aborts: [`go/internal/nassecrets/activate.go:521`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L521)
- E14 — activation fails before commit: [`go/internal/nassecrets/activate.go:536`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L536)
- E15 — pre/post swap restoration succeeds: [`go/internal/txn/txn.go:743`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L743)
- E16 — restoration fails; exit 125: [`go/internal/txn/txn.go:739`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L739)
- E17 — Swap postcondition fails before Swapped returned (abort Staged): [`go/internal/txn/txn.go:618`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L618), [`go/internal/nassecrets/activate.go:521`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L521)

## SET-01 First-run execution

**EXPLICIT — typestate workflow**

- **State owner:** `nassetup.firstRun.execute`
- **Representation:** Private typed prerequisite handles; opjournal steps; setupReport.Status
- **Semantics:** Not a restart-from-phase program counter: the attempt re-enters execute and each runStage reuses completed records only after applicable postcondition. secretsReady covers bootstrap-authentik-authority and secret-initialization. Failure exits the current attempt; SET-02/SET-03 govern resume and recovery. 19 typed handles and 21 journaled step names are distinct; see the machine-readable journalStages list.

```mermaid
flowchart TD
    start((START))
    n0["New attempt (conceptual)"]
    n1["databaseReady"]
    n2["secretsReady"]
    n3["storageReadyH"]
    n4["runtimeReady"]
    n5["adminReady"]
    n6["identityDatabasesReady"]
    n7["authorityReady"]
    n8["servicesActive"]
    n9["identityBootstrapped"]
    n10["runtimeTokenReady"]
    n11["accountsApplied"]
    n12["setupAppRetired"]
    n13["bootstrapRetiredH"]
    n14["linuxRetired"]
    n15["sharesReady"]
    n16["syncthingDone"]
    n17["policyApplied"]
    n18["verified"]
    n19["preflightDone"]
    n20["complete"]
    n21["complete-unverified"]
    n22["Attempt stopped (conceptual)"]
    start --> n0
    n0 -->|"E1: database"| n1
    n1 -->|"E2: secrets"| n2
    n2 -->|"E3: storage"| n3
    n3 -->|"E4: storage runtime"| n4
    n4 -->|"E5: local administrator"| n5
    n5 -->|"E6: regenerate identity databases"| n6
    n6 -->|"E7: permanent authority"| n7
    n7 -->|"E8: activate protected services"| n8
    n8 -->|"E9: identity bootstrap"| n9
    n9 -->|"E10: runtime token"| n10
    n10 -->|"E11: identity accounts"| n11
    n11 -->|"E12: retire setup app"| n12
    n12 -->|"E13: retire bootstrap authority"| n13
    n13 -->|"E14: retire bootstrap Linux"| n14
    n14 -->|"E15: share directories"| n15
    n15 -->|"E16: Syncthing reconciliation"| n16
    n16 -->|"E17: managed service policy"| n17
    n17 -->|"E18: verify identity"| n18
    n18 -->|"E19: optional final preflight"| n19
    n19 -->|"E20: final-state; ran preflight"| n20
    n19 -->|"E21: final-state; no final preflight"| n21
    n0 -->|"E22: invalid plan, password or journal admission"| n22
    n22 -->|"E23: new authorized invocation, reconstruct handles"| n0
    n0 -->|"E24: stage error returns; journal decides retry / recovery"| n22
    n1 -->|"E25: stage error returns; journal decides retry / recovery"| n22
    n2 -->|"E26: stage error returns; journal decides retry / recovery"| n22
    n3 -->|"E27: stage error returns; journal decides retry / recovery"| n22
    n4 -->|"E28: stage error returns; journal decides retry / recovery"| n22
    n5 -->|"E29: stage error returns; journal decides retry / recovery"| n22
    n6 -->|"E30: stage error returns; journal decides retry / recovery"| n22
    n7 -->|"E31: stage error returns; journal decides retry / recovery"| n22
    n8 -->|"E32: stage error returns; journal decides retry / recovery"| n22
    n9 -->|"E33: stage error returns; journal decides retry / recovery"| n22
    n10 -->|"E34: stage error returns; journal decides retry / recovery"| n22
    n11 -->|"E35: stage error returns; journal decides retry / recovery"| n22
    n12 -->|"E36: stage error returns; journal decides retry / recovery"| n22
    n13 -->|"E37: stage error returns; journal decides retry / recovery"| n22
    n14 -->|"E38: stage error returns; journal decides retry / recovery"| n22
    n15 -->|"E39: stage error returns; journal decides retry / recovery"| n22
    n16 -->|"E40: stage error returns; journal decides retry / recovery"| n22
    n17 -->|"E41: stage error returns; journal decides retry / recovery"| n22
    n18 -->|"E42: stage error returns; journal decides retry / recovery"| n22
    n19 -->|"E43: final-state write/readback or journal completion fails"| n22
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3,n4,n5,n6,n7,n8,n9,n10,n11,n12,n13,n14,n15,n16,n17,n18,n19,n20,n21 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n22 inferred
```

**Transition evidence**

- E1 — database: [`go/internal/nassetup/firstrun.go:692`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L692)
- E2 — secrets: [`go/internal/nassetup/firstrun.go:696`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L696)
- E3 — storage: [`go/internal/nassetup/firstrun.go:700`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L700)
- E4 — storage runtime: [`go/internal/nassetup/firstrun.go:704`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L704)
- E5 — local administrator: [`go/internal/nassetup/firstrun.go:708`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L708)
- E6 — regenerate identity databases: [`go/internal/nassetup/firstrun.go:712`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L712)
- E7 — permanent authority: [`go/internal/nassetup/firstrun.go:716`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L716)
- E8 — activate protected services: [`go/internal/nassetup/firstrun.go:720`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L720)
- E9 — identity bootstrap: [`go/internal/nassetup/firstrun.go:724`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L724)
- E10 — runtime token: [`go/internal/nassetup/firstrun.go:728`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L728)
- E11 — identity accounts: [`go/internal/nassetup/firstrun.go:732`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L732)
- E12 — retire setup app: [`go/internal/nassetup/firstrun.go:736`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L736)
- E13 — retire bootstrap authority: [`go/internal/nassetup/firstrun.go:740`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L740)
- E14 — retire bootstrap Linux: [`go/internal/nassetup/firstrun.go:744`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L744)
- E15 — share directories: [`go/internal/nassetup/firstrun.go:748`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L748)
- E16 — Syncthing reconciliation: [`go/internal/nassetup/firstrun.go:752`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L752)
- E17 — managed service policy: [`go/internal/nassetup/firstrun.go:756`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L756)
- E18 — verify identity: [`go/internal/nassetup/firstrun.go:760`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L760)
- E19 — optional final preflight: [`go/internal/nassetup/firstrun.go:764`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L764)
- E20 — final-state; ran preflight: [`go/internal/nassetup/firstrun.go:647`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L647)
- E21 — final-state; no final preflight: [`go/internal/nassetup/firstrun.go:645`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L645)
- E22 — invalid plan, password or journal admission: [`go/internal/nassetup/firstrun.go:322`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L322)
- E23 — new authorized invocation, reconstruct handles: [`go/internal/nassetup/firstrun.go:800`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L800)
- E24 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:692`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L692)
- E25 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:696`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L696)
- E26 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:700`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L700)
- E27 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:704`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L704)
- E28 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:708`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L708)
- E29 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:712`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L712)
- E30 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:716`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L716)
- E31 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:720`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L720)
- E32 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:724`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L724)
- E33 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:728`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L728)
- E34 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:732`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L732)
- E35 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:736`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L736)
- E36 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:740`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L740)
- E37 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:744`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L744)
- E38 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:748`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L748)
- E39 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:752`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L752)
- E40 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:756`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L756)
- E41 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:760`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L760)
- E42 — stage error returns; journal decides retry / recovery: [`go/internal/nassetup/firstrun.go:764`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L764)
- E43 — final-state write/readback or journal completion fails: [`go/internal/nassetup/firstrun.go:659`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L659), [`go/internal/nassetup/firstrun.go:665`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L665)

## SET-02 Operation journal

**EXPLICIT — persisted named status protocol**

- **State owner:** `opjournal.OperationJournal and identity cancellation`
- **Representation:** Value["status"]; workflow and fingerprint guard
- **Semantics:** Status is string-valued, not a type-enforced FSM. Shared methods write states; callers impose ordering. Completed/cancelled journals may be replaced by new operations; this is not rollback. CompleteStep clears currentStep without setting top-level complete.

```mermaid
flowchart TD
    start((START))
    n0["No journal (conceptual)"]
    n1["pending"]
    n2["running"]
    n3["resuming"]
    n4["failed"]
    n5["reconciled"]
    n6["manual-recovery-required"]
    n7["complete"]
    n8["cancelled"]
    start --> n0
    n0 -->|"E1: OpenCreate"| n1
    n1 -->|"E2: StartStep"| n2
    n2 -->|"E3: complete step / next step"| n2
    n1 -->|"E4: Open same unfinished workflow and fingerprint"| n3
    n2 -->|"E5: reopen interrupted same workflow"| n3
    n4 -->|"E6: reopen matching failed operation"| n3
    n5 -->|"E7: reopen acknowledged operation"| n3
    n3 -->|"E8: StartStep"| n2
    n3 -->|"E9: reopen interrupted resume"| n3
    n2 -->|"E10: definite failure; manual false"| n4
    n2 -->|"E11: manual or ambiguous failure"| n6
    n3 -->|"E12: Fail before next step"| n4
    n3 -->|"E13: manual failure before next step"| n6
    n6 -->|"E14: acknowledge or verified recovery step"| n5
    n2 -->|"E15: Complete"| n7
    n3 -->|"E16: all steps recovered; Complete"| n7
    n4 -->|"E17: account only; fingerprint + revision + all steps definite"| n8
    n7 -->|"E18: new operation replaces finished journal"| n1
    n8 -->|"E19: new operation replaces finished journal"| n1
    n1 -->|"E20: Fail before first successful step"| n4
    n1 -->|"E21: Fail manual before first successful step"| n6
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3,n4,n5,n6,n7,n8 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0 inferred
```

**Transition evidence**

- E1 — OpenCreate: [`go/internal/opjournal/opjournal.go:151`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L151)
- E2 — StartStep: [`go/internal/opjournal/opjournal.go:286`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L286)
- E3 — complete step / next step: [`go/internal/opjournal/opjournal.go:303`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L303)
- E4 — Open same unfinished workflow and fingerprint: [`go/internal/opjournal/opjournal.go:139`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L139)
- E5 — reopen interrupted same workflow: [`go/internal/opjournal/opjournal.go:139`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L139)
- E6 — reopen matching failed operation: [`go/internal/opjournal/opjournal.go:139`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L139)
- E7 — reopen acknowledged operation: [`go/internal/opjournal/opjournal.go:139`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L139)
- E8 — StartStep: [`go/internal/opjournal/opjournal.go:286`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L286)
- E9 — reopen interrupted resume: [`go/internal/opjournal/opjournal.go:139`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L139)
- E10 — definite failure; manual false: [`go/internal/opjournal/opjournal.go:311`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L311)
- E11 — manual or ambiguous failure: [`go/internal/opjournal/opjournal.go:309`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L309)
- E12 — Fail before next step: [`go/internal/opjournal/opjournal.go:323`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L323)
- E13 — manual failure before next step: [`go/internal/opjournal/opjournal.go:323`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L323)
- E14 — acknowledge or verified recovery step: [`go/internal/opjournal/opjournal.go:181`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L181), [`go/internal/opjournal/opjournal.go:217`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L217)
- E15 — Complete: [`go/internal/opjournal/opjournal.go:340`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L340)
- E16 — all steps recovered; Complete: [`go/internal/opjournal/opjournal.go:340`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L340)
- E17 — account only; fingerprint + revision + all steps definite: [`go/internal/identity/accounts.go:191`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L191)
- E18 — new operation replaces finished journal: [`go/internal/opjournal/opjournal.go:151`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L151)
- E19 — new operation replaces finished journal: [`go/internal/opjournal/opjournal.go:151`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L151)
- E20 — Fail before first successful step: [`go/internal/opjournal/opjournal.go:323`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L323)
- E21 — Fail manual before first successful step: [`go/internal/opjournal/opjournal.go:323`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L323)

## SET-03 Journaled step

**EXPLICIT — persisted named status protocol**

- **State owner:** `opjournal record + account-specific override`
- **Representation:** steps[step]["status"]; currentStep pointer
- **Semantics:** Per-step state is independent from journal top-level status. Generic methods do not enforce transition legality; completed-step postcondition can demote a step to failed. Identity ambiguous mutation overrides failed to manual-recovery-required.

```mermaid
flowchart TD
    start((START))
    n0["No record (conceptual)"]
    n1["running"]
    n2["complete"]
    n3["failed"]
    n4["manual-recovery-required"]
    start --> n0
    n0 -->|"E1: StartStep"| n1
    n1 -->|"E2: CompleteStep"| n2
    n1 -->|"E3: FailStep"| n3
    n3 -->|"E4: retry permitted"| n1
    n3 -->|"E5: verified manual recovery"| n2
    n2 -->|"E6: setup postcondition no longer holds"| n3
    n3 -->|"E7: account mutation is ambiguous"| n4
    n2 -->|"E8: explicitly reconfirmed password reapply"| n1
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3,n4 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0 inferred
```

**Transition evidence**

- E1 — StartStep: [`go/internal/opjournal/opjournal.go:283`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L283)
- E2 — CompleteStep: [`go/internal/opjournal/opjournal.go:217`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L217)
- E3 — FailStep: [`go/internal/opjournal/opjournal.go:320`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L320)
- E4 — retry permitted: [`go/internal/opjournal/opjournal.go:283`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L283)
- E5 — verified manual recovery: [`go/internal/opjournal/opjournal.go:217`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L217)
- E6 — setup postcondition no longer holds: [`go/internal/nassetup/firstrun.go:37`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L37)
- E7 — account mutation is ambiguous: [`go/internal/identity/accounts.go:63`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L63)
- E8 — explicitly reconfirmed password reapply: [`go/internal/identity/accounts.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L491)

## SET-04 First-start detached job

**EXPLICIT — persisted job status + synthetic projection**

- **State owner:** `Cockpit API + nas-setup job worker`
- **Representation:** StartOutcome submitted; job JSON status; pending synthesized if file absent
- **Semantics:** submitted/pending can be API-only, running/complete/failed worker-produced. Worker result write failures or abrupt death can leave old status. complete-unverified/cancelled recognized by some readers but no ordinary worker writer emits them; final setupReport.Status differs from job status.

```mermaid
flowchart TD
    start((START))
    n0["No job (conceptual)"]
    n1["submitted"]
    n2["pending"]
    n3["running"]
    n4["complete"]
    n5["failed"]
    n6["failed (response only)"]
    start --> n0
    n0 -->|"E1: launch transient first-start unit"| n1
    n1 -->|"E2: poll before result file exists"| n2
    n2 -->|"E3: worker durably starts"| n3
    n1 -->|"E4: first poll already running"| n3
    n3 -->|"E5: RunFirstRun returns success and result saved"| n4
    n3 -->|"E6: worker error handler"| n5
    n2 -->|"E7: early worker error with job identity"| n5
    n1 -->|"E8: owner dead; storage idle; resume"| n6
    n2 -->|"E9: owner dead; storage idle; resume"| n6
    n3 -->|"E10: owner dead; storage idle; resume"| n6
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3,n4,n5 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n6 inferred
```

**Transition evidence**

- E1 — launch transient first-start unit: [`go/internal/cockpitapi/firststart.go:307`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/firststart.go#L307)
- E2 — poll before result file exists: [`go/internal/cockpitapi/status.go:223`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/status.go#L223)
- E3 — worker durably starts: [`go/internal/nassetup/job.go:220`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/job.go#L220)
- E4 — first poll already running: [`go/internal/nassetup/job.go:220`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/job.go#L220)
- E5 — RunFirstRun returns success and result saved: [`go/internal/nassetup/job.go:227`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/job.go#L227)
- E6 — worker error handler: [`go/internal/nassetup/job.go:156`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/job.go#L156)
- E7 — early worker error with job identity: [`go/internal/nassetup/job.go:156`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/job.go#L156)
- E8 — owner dead; storage idle; resume: [`go/internal/cockpitapi/server.go:595`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/server.go#L595)
- E9 — owner dead; storage idle; resume: [`go/internal/cockpitapi/server.go:595`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/server.go#L595)
- E10 — owner dead; storage idle; resume: [`go/internal/cockpitapi/server.go:595`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/server.go#L595)

## SET-05 First-start readiness

**DERIVED (not FSM) — computed status classifier**

- **State owner:** `nassetup.firstStartStatus`
- **Representation:** firstStartStatus.Status derived from files, plan, journal and authority probes
- **Semantics:** Recomputed per inspection. These are classification branches, not transitions between durable status values. Failed validation does not mutate setup journal.

```mermaid
flowchart TD
    start((START))
    n0["Observe (not a stored state)"]
    n1["state-invalid"]
    n2["journal-unreadable"]
    n3["journal-invalid"]
    n4["manual-recovery-required"]
    n5["configuration-missing"]
    n6["configuration-invalid"]
    n7["ready"]
    n8["configuration-changed"]
    n9["state-drift"]
    n10["complete"]
    n11["complete-unverified"]
    start --> n0
    n0 -->|"E1: unreadable / invalid state"| n1
    n0 -->|"E2: incomplete setup + unreadable journal"| n2
    n0 -->|"E3: wrong/invalid journal"| n3
    n0 -->|"E4: journal blocker"| n4
    n0 -->|"E5: config not available"| n5
    n0 -->|"E6: validation fails"| n6
    n0 -->|"E7: valid incomplete setup, no blocker"| n7
    n0 -->|"E8: completed plan digest differs"| n8
    n0 -->|"E9: completed plan, unhealthy authorities"| n9
    n0 -->|"E10: completed state and healthy"| n10
    n0 -->|"E11: completed state without final preflight"| n11
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0 inferred
    classDef derived fill:#fef3c7,stroke:#d97706,color:#451a03
    class n1,n2,n3,n4,n5,n6,n7,n8,n9,n10,n11 derived
```

**Transition evidence**

- E1 — unreadable / invalid state: [`go/internal/nassetup/journal.go:272`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L272)
- E2 — incomplete setup + unreadable journal: [`go/internal/nassetup/journal.go:285`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L285)
- E3 — wrong/invalid journal: [`go/internal/nassetup/journal.go:288`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L288)
- E4 — journal blocker: [`go/internal/nassetup/journal.go:297`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L297)
- E5 — config not available: [`go/internal/nassetup/journal.go:304`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L304)
- E6 — validation fails: [`go/internal/nassetup/journal.go:316`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L316)
- E7 — valid incomplete setup, no blocker: [`go/internal/nassetup/journal.go:332`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L332)
- E8 — completed plan digest differs: [`go/internal/nassetup/journal.go:372`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L372)
- E9 — completed plan, unhealthy authorities: [`go/internal/nassetup/journal.go:385`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L385)
- E10 — completed state and healthy: [`go/internal/nassetup/journal.go:387`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L387)
- E11 — completed state without final preflight: [`go/internal/nassetup/firstrun.go:645`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L645)

## SET-06 Storage provisioning

**IMPLICIT — irreversible guarded workflow**

- **State owner:** `nas-setup-storage + first-run journal`
- **Representation:** Reviewed device identity; pool/dataset presence; wipe/create side effects; journal storage mutation
- **Semantics:** No automatic rollback of pool creation/wipes. The journal records intent; repeated disk identity checks guard each wipe and pool creation. Storage errors stop attempt; first-run manual recovery/reconciliation rules govern retry.

```mermaid
flowchart TD
    start((START))
    n0["Reviewed plan"]
    n1["Check pool presence"]
    n2["Rejected"]
    n3["Wiping approved devices"]
    n4["Creating pool"]
    n5["Pool adopted"]
    n6["Dataset check/create"]
    n7["Storage prepared"]
    n8["Recovery required (attempt stopped)"]
    start --> n0
    n0 -->|"E1: validate plan, compare reviewed presence"| n1
    n1 -->|"E2: presence changed since review"| n2
    n1 -->|"E3: new pool and wipe selected"| n3
    n3 -->|"E4: verify all devices then wipe next"| n3
    n3 -->|"E5: all wipes done; reverify"| n4
    n1 -->|"E6: new pool without wipe; verify"| n4
    n1 -->|"E7: no create devices, pool exists"| n5
    n4 -->|"E8: creation + autotrim success"| n6
    n5 -->|"E9: inspect dataset"| n6
    n6 -->|"E10: encryption matches or created; unencrypted mount checked"| n7
    n3 -->|"E11: wipe or verification error"| n8
    n4 -->|"E12: creation error"| n8
    n6 -->|"E13: dataset error"| n8
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8 inferred
```

**Transition evidence**

- E1 — validate plan, compare reviewed presence: [`go/cmd/nas-setup-storage/main.go:327`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L327)
- E2 — presence changed since review: [`go/cmd/nas-setup-storage/main.go:332`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L332)
- E3 — new pool and wipe selected: [`go/cmd/nas-setup-storage/main.go:394`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L394)
- E4 — verify all devices then wipe next: [`go/cmd/nas-setup-storage/main.go:403`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L403)
- E5 — all wipes done; reverify: [`go/cmd/nas-setup-storage/main.go:417`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L417)
- E6 — new pool without wipe; verify: [`go/cmd/nas-setup-storage/main.go:417`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L417)
- E7 — no create devices, pool exists: [`go/cmd/nas-setup-storage/main.go:334`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L334)
- E8 — creation + autotrim success: [`go/cmd/nas-setup-storage/main.go:339`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L339)
- E9 — inspect dataset: [`go/cmd/nas-setup-storage/main.go:342`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L342)
- E10 — encryption matches or created; unencrypted mount checked: [`go/cmd/nas-setup-storage/main.go:383`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L383)
- E11 — wipe or verification error: [`go/cmd/nas-setup-storage/main.go:403`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L403), [`go/internal/nassetup/firstrun.go:463`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L463)
- E12 — creation error: [`go/cmd/nas-setup-storage/main.go:417`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L417), [`go/internal/nassetup/firstrun.go:463`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L463)
- E13 — dataset error: [`go/cmd/nas-setup-storage/main.go:342`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L342), [`go/internal/nassetup/firstrun.go:463`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L463)

## SET-07 KeePass database provisioning

**IMPLICIT — guarded resource workflow**

- **State owner:** `setupkp.Database.VerifyOrCreate`
- **Representation:** Mode, dataset encryption classification, existence, moved aside file
- **Semantics:** Outcome enum Existing/Created is a result, not the transition controller. Existing database with encrypted dataset key must never be replaced. No backup restoration is shown on create failure: moved-aside file is retained.

```mermaid
flowchart TD
    start((START))
    n0["Inspect existing path"]
    n1["Existing"]
    n2["Refused"]
    n3["Create admitted"]
    n4["Previous preserved"]
    n5["Creating"]
    n6["Created"]
    n7["Failed (previous may be preserved)"]
    start --> n0
    n0 -->|"E1: verify-only or encrypted dataset; opens successfully"| n1
    n0 -->|"E2: missing verify-only, nonregular, or encrypted key database cannot open"| n2
    n0 -->|"E3: create mode and strong password"| n3
    n3 -->|"E4: present, replace allowed; move non-replacing"| n4
    n3 -->|"E5: no previous database"| n5
    n4 -->|"E6: new database at original path"| n5
    n5 -->|"E7: regular readback and opens"| n6
    n5 -->|"E8: create or verification error"| n7
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7 inferred
```

**Transition evidence**

- E1 — verify-only or encrypted dataset; opens successfully: [`go/internal/setupkp/setupkp.go:264`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L264)
- E2 — missing verify-only, nonregular, or encrypted key database cannot open: [`go/internal/setupkp/setupkp.go:266`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L266)
- E3 — create mode and strong password: [`go/internal/setupkp/setupkp.go:273`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L273)
- E4 — present, replace allowed; move non-replacing: [`go/internal/setupkp/setupkp.go:285`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L285)
- E5 — no previous database: [`go/internal/setupkp/setupkp.go:297`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L297)
- E6 — new database at original path: [`go/internal/setupkp/setupkp.go:297`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L297)
- E7 — regular readback and opens: [`go/internal/setupkp/setupkp.go:309`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L309)
- E8 — create or verification error: [`go/internal/setupkp/setupkp.go:304`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L304)

## SET-08 Setup capability lifecycle

**IMPLICIT — persistent security protocol**

- **State owner:** `cockpitapi capability lookup/issue/revoke`
- **Representation:** hash-named capability record, scope, IssuedAt, LastUsedAt, job/completion identity
- **Semantics:** Scope mismatch rejects but does not remove a record in another scope. Expiration is checked on lookup; old capability does not authorize a new job. Job resume revokes prior tokens before issuing a new one.

```mermaid
flowchart TD
    start((START))
    n0["Absent"]
    n1["Issued"]
    n2["Expired (on lookup)"]
    n3["Revoked"]
    start --> n0
    n0 -->|"E1: issue scoped capability with timestamps"| n1
    n0 -->|"E2: issue bound completed-plan capability"| n1
    n1 -->|"E3: valid scope and live bound identity; refresh last-use"| n1
    n1 -->|"E4: absolute or inactivity window exceeded"| n2
    n1 -->|"E5: malformed, stale job or completion identity; remove"| n3
    n1 -->|"E6: explicit job/all revocation"| n3
    n2 -->|"E7: remove matching-scope record"| n3
    n3 -->|"E8: record removed"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3 inferred
```

**Transition evidence**

- E1 — issue scoped capability with timestamps: [`go/internal/cockpitapi/capability.go:184`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L184)
- E2 — issue bound completed-plan capability: [`go/internal/cockpitapi/capability.go:191`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L191)
- E3 — valid scope and live bound identity; refresh last-use: [`go/internal/cockpitapi/capability.go:252`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L252)
- E4 — absolute or inactivity window exceeded: [`go/internal/cockpitapi/capability.go:227`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L227)
- E5 — malformed, stale job or completion identity; remove: [`go/internal/cockpitapi/capability.go:247`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L247)
- E6 — explicit job/all revocation: [`go/internal/cockpitapi/capability.go:300`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L300)
- E7 — remove matching-scope record: [`go/internal/cockpitapi/capability.go:228`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L228)
- E8 — record removed: [`go/internal/cockpitapi/capability.go:221`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/capability.go#L221)

## SEC-02 Secret activation and service verification

**IMPLICIT — transaction orchestration**

- **State owner:** `nassecrets.activation.execute`
- **Representation:** staged/swapped/committed handles, mode, ready file, systemd and return codes
- **Semantics:** This is the caller of SEC-01, not an alternative transaction. afterCommit error cannot undo the committed root. SetupMode and RuntimeMode are sealed input variants, not runtime states.

```mermaid
flowchart TD
    start((START))
    n0["Locked or prior active tree"]
    n1["Prepare and install staged secrets"]
    n2["Setup migration"]
    n3["Swap"]
    n4["Start setup identity subset"]
    n5["Start protected runtime stack"]
    n6["Verify services"]
    n7["Committed"]
    n8["Abort / rollback"]
    n9["Manual recovery 125"]
    n10["Activated"]
    n11["Committed with error"]
    start --> n0
    n0 -->|"E1: validate/fetch secrets and install"| n1
    n1 -->|"E2: setup mode starts migration before swap"| n2
    n1 -->|"E3: runtime mode or preparation completed"| n3
    n2 -->|"E4: migration success"| n3
    n3 -->|"E5: SetupMode"| n4
    n3 -->|"E6: RuntimeMode"| n5
    n4 -->|"E7: check identity"| n6
    n5 -->|"E8: check identity and start outpost"| n6
    n6 -->|"E9: Swapped.Commit"| n7
    n1 -->|"E10: prepare/install fails"| n8
    n2 -->|"E11: migration failure"| n8
    n3 -->|"E12: swap failure"| n8
    n4 -->|"E13: start or verification failure"| n8
    n5 -->|"E14: start or verification failure"| n8
    n6 -->|"E15: verification failure"| n8
    n6 -->|"E16: commit cleanup fails"| n9
    n7 -->|"E17: postcommit succeeds"| n10
    n7 -->|"E18: postcommit fails"| n11
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10,n11 inferred
```

**Transition evidence**

- E1 — validate/fetch secrets and install: [`go/internal/nassecrets/activate.go:520`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L520)
- E2 — setup mode starts migration before swap: [`go/internal/nassecrets/activate.go:528`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L528)
- E3 — runtime mode or preparation completed: [`go/internal/nassecrets/activate.go:531`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L531)
- E4 — migration success: [`go/internal/nassecrets/activate.go:531`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L531)
- E5 — SetupMode: [`go/internal/nassecrets/activate.go:1261`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L1261)
- E6 — RuntimeMode: [`go/internal/nassecrets/activate.go:1265`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L1265)
- E7 — check identity: [`go/internal/nassecrets/activate.go:1270`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L1270)
- E8 — check identity and start outpost: [`go/internal/nassecrets/activate.go:1270`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L1270)
- E9 — Swapped.Commit: [`go/internal/nassecrets/activate.go:538`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L538)
- E10 — prepare/install fails: [`go/internal/nassecrets/activate.go:521`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L521)
- E11 — migration failure: [`go/internal/nassecrets/activate.go:529`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L529)
- E12 — swap failure: [`go/internal/nassecrets/activate.go:521`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L521)
- E13 — start or verification failure: [`go/internal/nassecrets/activate.go:536`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L536)
- E14 — start or verification failure: [`go/internal/nassecrets/activate.go:536`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L536)
- E15 — verification failure: [`go/internal/nassecrets/activate.go:536`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L536)
- E16 — commit cleanup fails: [`go/internal/nassecrets/activate.go:541`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L541)
- E17 — postcommit succeeds: [`go/internal/nassecrets/activate.go:547`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L547)
- E18 — postcommit fails: [`go/internal/nassecrets/activate.go:543`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L543)

## SEC-03 Runtime secret stop / lock

**IMPLICIT — marker and consumer lifecycle**

- **State owner:** `nas-secrets cmdStop`
- **Representation:** ready file, protected target activity, secret root
- **Semantics:** Removing readiness is its own transition, before stopping units; failed stop may leave runtime data retained but not ready. This is distinct from ZFS keystatus.

```mermaid
flowchart TD
    start((START))
    n0["Ready tree"]
    n1["Readiness removed"]
    n2["Consumers stopping"]
    n3["Runtime secrets removed"]
    n4["Stopped attempt / not ready"]
    start --> n0
    n0 -->|"E1: remove ready under secrets lock"| n1
    n1 -->|"E2: stop protected target"| n2
    n2 -->|"E3: protected consumers stopped; remove tree"| n3
    n2 -->|"E4: consumer stop fails"| n4
    n3 -->|"E5: separate successful activation; not direct command-stop transition"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4 inferred
```

**Transition evidence**

- E1 — remove ready under secrets lock: [`go/internal/nassecrets/commands.go:400`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/commands.go#L400)
- E2 — stop protected target: [`go/internal/nassecrets/commands.go:403`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/commands.go#L403)
- E3 — protected consumers stopped; remove tree: [`go/internal/nassecrets/commands.go:409`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/commands.go#L409)
- E4 — consumer stop fails: [`go/internal/nassecrets/commands.go:403`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/commands.go#L403)
- E5 — separate successful activation; not direct command-stop transition: [`go/internal/nassecrets/activate.go:547`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L547)

## SEC-04 Unlock request throttle

**IMPLICIT — single-flight + timed backoff**

- **State owner:** `unlockapi.Throttle and Slot`
- **Representation:** running, failures, until, Slot.done
- **Semantics:** A rate-limit controller, not appliance readiness. Running rejects 409; backoff rejects 429; failure count has bounded exponential delay. Success resets count; release twice panics.

```mermaid
flowchart TD
    start((START))
    n0["Idle"]
    n1["Running"]
    n2["Backoff"]
    start --> n0
    n0 -->|"E1: Acquire sets running"| n1
    n1 -->|"E2: another request rejected 409"| n1
    n1 -->|"E3: Release success, zero failures/deadline"| n0
    n1 -->|"E4: Release failure, set until"| n2
    n2 -->|"E5: before deadline; reject 429"| n2
    n2 -->|"E6: deadline elapsed; next Acquire"| n1
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2 inferred
```

**Transition evidence**

- E1 — Acquire sets running: [`go/internal/unlockapi/server.go:327`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L327)
- E2 — another request rejected 409: [`go/internal/unlockapi/server.go:316`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L316)
- E3 — Release success, zero failures/deadline: [`go/internal/unlockapi/server.go:350`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L350)
- E4 — Release failure, set until: [`go/internal/unlockapi/server.go:358`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L358)
- E5 — before deadline; reject 429: [`go/internal/unlockapi/server.go:321`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L321)
- E6 — deadline elapsed; next Acquire: [`go/internal/unlockapi/server.go:327`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L327)

## SEC-05 Browser unlock operation

**IMPLICIT — authorized request lifecycle**

- **State owner:** `unlockapi.Server.activate / Host`
- **Representation:** setup file, ready marker, throttle, activation result
- **Semantics:** Outcome enum represents response classification, not stored host state; RolledBack response is used for non-password activation failures without proving rollback completed. Lock state is independently observed.

```mermaid
flowchart TD
    start((START))
    n0["Request received"]
    n1["Rejected"]
    n2["Already unlocked"]
    n3["Activation underway"]
    n4["Activated"]
    n5["WrongPassword / RolledBack / TimedOut"]
    n6["Error response"]
    start --> n0
    n0 -->|"E1: authorization or body invalid"| n1
    n0 -->|"E2: setup not complete"| n1
    n0 -->|"E3: ready exists"| n2
    n0 -->|"E4: setup complete, locked, slot acquired"| n3
    n0 -->|"E5: slot busy or backoff"| n1
    n3 -->|"E6: nas-secrets success"| n4
    n3 -->|"E7: non-success result"| n5
    n5 -->|"E8: if still locked, restore locked identity"| n6
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6 inferred
```

**Transition evidence**

- E1 — authorization or body invalid: [`go/internal/unlockapi/server.go:469`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L469)
- E2 — setup not complete: [`go/internal/unlockapi/server.go:482`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L482)
- E3 — ready exists: [`go/internal/unlockapi/server.go:486`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L486)
- E4 — setup complete, locked, slot acquired: [`go/internal/unlockapi/server.go:490`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L490)
- E5 — slot busy or backoff: [`go/internal/unlockapi/server.go:490`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L490)
- E6 — nas-secrets success: [`go/internal/unlockapi/server.go:62`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L62)
- E7 — non-success result: [`go/internal/unlockapi/server.go:506`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L506)
- E8 — if still locked, restore locked identity: [`go/internal/unlockapi/server.go:507`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L507)

## SEC-06 Caddy exposure selection

**IMPLICIT — distributed marker/revision-gated routing**

- **State owner:** `nas-caddy selector / systemd`
- **Representation:** active Caddy import, state.json, ready, Git desired/applied, validation
- **Semantics:** Different from service readiness: full routes require both markers plus current desired/applied generation, validation and successful reload. Locked and bootstrap are distinct exposure policies; reload failure can stop Caddy.

```mermaid
flowchart TD
    start((START))
    n0["Selector invoked"]
    n1["Locked routes"]
    n2["Bootstrap routes"]
    n3["Validate current generation"]
    n4["Full routes"]
    n5["Caddy stopped"]
    start --> n0
    n0 -->|"E1: setup state exists, readiness absent"| n1
    n0 -->|"E2: otherwise load bootstrap first"| n2
    n2 -->|"E3: setup or runtime marker absent; no full promotion"| n2
    n2 -->|"E4: both markers; reconcile synchronously"| n3
    n3 -->|"E5: bounded attempts; generated or managed invalid"| n3
    n3 -->|"E6: desired == applied, validated, select/reload"| n4
    n4 -->|"E7: full reload fails; fallback"| n2
    n1 -->|"E8: selected reload fails"| n5
    n2 -->|"E9: selected reload fails"| n5
    n4 -->|"E10: marker or generation watcher changes"| n0
    n1 -->|"E11: marker or generation watcher changes"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5 inferred
```

**Transition evidence**

- E1 — setup state exists, readiness absent: [`modules/nas/config/caddy-bootstrap.nix:348`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L348)
- E2 — otherwise load bootstrap first: [`modules/nas/config/caddy-bootstrap.nix:295`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L295)
- E3 — setup or runtime marker absent; no full promotion: [`modules/nas/config/caddy-bootstrap.nix:356`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L356)
- E4 — both markers; reconcile synchronously: [`modules/nas/config/caddy-bootstrap.nix:357`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L357)
- E5 — bounded attempts; generated or managed invalid: [`modules/nas/config/caddy-bootstrap.nix:364`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L364)
- E6 — desired == applied, validated, select/reload: [`modules/nas/config/caddy-bootstrap.nix:365`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L365)
- E7 — full reload fails; fallback: [`modules/nas/config/caddy-bootstrap.nix:295`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L295)
- E8 — selected reload fails: [`modules/nas/config/caddy-bootstrap.nix:303`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L303)
- E9 — selected reload fails: [`modules/nas/config/caddy-bootstrap.nix:303`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L303)
- E10 — marker or generation watcher changes: [`modules/nas/config/caddy-bootstrap.nix:426`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L426)
- E11 — marker or generation watcher changes: [`modules/nas/config/caddy-bootstrap.nix:426`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/caddy-bootstrap.nix#L426)

## SEC-07 Encrypted ZFS mount/key lifecycle

**IMPLICIT — native resource lifecycle**

- **State owner:** `nas-zfs unlock / lock`
- **Representation:** ZFS pool imported, keystatus, mounted, key file; native state
- **Semantics:** Native ZFS state, not the web lock indicator. Unlock verifies fingerprint before load. Lock stops watchers/target, evicts keys, removes staged key. Failure can leave partial native state; no general rollback. Unencrypted dataset skips key loading.

```mermaid
flowchart TD
    start((START))
    n0["Pool not imported / observed"]
    n1["Pool imported"]
    n2["Key available"]
    n3["Dataset mounted"]
    n4["Consumers stopped"]
    n5["Unmounted"]
    n6["Key unloaded"]
    n7["Staged key removed"]
    start --> n0
    n0 -->|"E1: import if needed"| n1
    n1 -->|"E2: encrypted, verify fingerprint, load if unavailable"| n2
    n1 -->|"E3: unencrypted; mount if needed"| n3
    n2 -->|"E4: mount if needed, verify mountpoint"| n3
    n3 -->|"E5: lock: stop paths + target"| n4
    n4 -->|"E6: unmount if mounted"| n5
    n5 -->|"E7: unload if available"| n6
    n6 -->|"E8: remove key file"| n7
    n7 -->|"E9: new activation stages key, invokes unlock"| n1
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7 inferred
```

**Transition evidence**

- E1 — import if needed: [`go/cmd/nas-zfs/lifecycle.go:152`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L152)
- E2 — encrypted, verify fingerprint, load if unavailable: [`go/cmd/nas-zfs/lifecycle.go:183`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L183)
- E3 — unencrypted; mount if needed: [`go/cmd/nas-zfs/lifecycle.go:194`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L194)
- E4 — mount if needed, verify mountpoint: [`go/cmd/nas-zfs/lifecycle.go:194`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L194)
- E5 — lock: stop paths + target: [`go/cmd/nas-zfs/lifecycle.go:209`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L209)
- E6 — unmount if mounted: [`go/cmd/nas-zfs/lifecycle.go:239`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L239)
- E7 — unload if available: [`go/cmd/nas-zfs/lifecycle.go:250`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L250)
- E8 — remove key file: [`go/cmd/nas-zfs/lifecycle.go:215`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/lifecycle.go#L215)
- E9 — new activation stages key, invokes unlock: [`go/internal/nassecrets/activate.go:1208`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L1208)

## SEC-08 Encrypted ZFS root creation

**IMPLICIT — compensating resource transaction**

- **State owner:** `nas-zfs create`
- **Representation:** temporary key, created flag, ZFS dataset and properties
- **Semantics:** Target dataset must not exist. Cleanup destroys only a dataset reported created by this attempt, non-recursively; error 125 denotes incomplete cleanup.

```mermaid
flowchart TD
    start((START))
    n0["Prechecks"]
    n1["Temp key reserved"]
    n2["Creating dataset"]
    n3["Dataset owned by attempt"]
    n4["Configuring / locking"]
    n5["Completed"]
    n6["Cleanup"]
    n7["Failed cleanly"]
    n8["Manual recovery 125"]
    start --> n0
    n0 -->|"E1: allowed, no existing target, read key + mktemp"| n1
    n1 -->|"E2: install temporary key and create"| n2
    n2 -->|"E3: creation completes"| n3
    n3 -->|"E4: set properties / finish"| n4
    n4 -->|"E5: finish success; remove temporary key"| n5
    n2 -->|"E6: create error; remove temp key"| n6
    n4 -->|"E7: failure after creation; destroy owned dataset"| n6
    n6 -->|"E8: cleanup succeeds; return original error"| n7
    n6 -->|"E9: destroy or temp-key cleanup fails"| n8
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8 inferred
```

**Transition evidence**

- E1 — allowed, no existing target, read key + mktemp: [`go/cmd/nas-zfs/create.go:79`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L79)
- E2 — install temporary key and create: [`go/cmd/nas-zfs/create.go:101`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L101)
- E3 — creation completes: [`go/cmd/nas-zfs/create.go:107`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L107)
- E4 — set properties / finish: [`go/cmd/nas-zfs/create.go:136`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L136)
- E5 — finish success; remove temporary key: [`go/cmd/nas-zfs/create.go:81`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L81)
- E6 — create error; remove temp key: [`go/cmd/nas-zfs/create.go:81`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L81)
- E7 — failure after creation; destroy owned dataset: [`go/cmd/nas-zfs/create.go:119`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L119)
- E8 — cleanup succeeds; return original error: [`go/cmd/nas-zfs/create.go:131`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L131)
- E9 — destroy or temp-key cleanup fails: [`go/cmd/nas-zfs/create.go:129`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/create.go#L129)

## OPS-01 Appliance operation coordination

**IMPLICIT — lock + delegated capability lifecycle**

- **State owner:** `oplock.Operation`
- **Representation:** kernel flock, owner record/token and published/released flags
- **Semantics:** ReserveOperation only probes lock and returns token; no reservation remains. Inherited token validates class coverage and lock owner; child does not acquire/release parent lock. Not a multi-lock class semaphore.

```mermaid
flowchart TD
    start((START))
    n0["Free"]
    n1["Acquiring"]
    n2["Held / owner published"]
    n3["Delegated child (parent still held)"]
    start --> n0
    n0 -->|"E1: reservation probes then unlocks"| n0
    n0 -->|"E2: Acquire without inherited token"| n1
    n1 -->|"E3: token, metadata and fsync successful"| n2
    n1 -->|"E4: acquisition/metadata failure; release"| n0
    n2 -->|"E5: other acquire rejected/busy"| n2
    n2 -->|"E6: valid inherited token"| n3
    n3 -->|"E7: child release does not unlock"| n2
    n2 -->|"E8: Release restores env/clears record/unlocks"| n0
    n0 -->|"E9: CancelReservation validates only"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3 inferred
```

**Transition evidence**

- E1 — reservation probes then unlocks: [`go/internal/oplock/oplock.go:396`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L396)
- E2 — Acquire without inherited token: [`go/internal/oplock/oplock.go:468`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L468)
- E3 — token, metadata and fsync successful: [`go/internal/oplock/oplock.go:494`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L494)
- E4 — acquisition/metadata failure; release: [`go/internal/oplock/oplock.go:327`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L327)
- E5 — other acquire rejected/busy: [`go/internal/oplock/oplock.go:411`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L411)
- E6 — valid inherited token: [`go/internal/oplock/oplock.go:456`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L456)
- E7 — child release does not unlock: [`go/internal/oplock/oplock.go:510`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L510)
- E8 — Release restores env/clears record/unlocks: [`go/internal/oplock/oplock.go:521`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L521)
- E9 — CancelReservation validates only: [`go/internal/oplock/oplock.go:424`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplock/oplock.go#L424)

## OPS-02 Rollback guard

**EXPLICIT — persisted named state protocol**

- **State owner:** `nas-v2 rollbackGuard`
- **Representation:** guardRecord.State; RollbackArmed/RollbackClaimed; completed/failed/cancelled/collected
- **Semantics:** State and timer activity are separate; armed record can exist if systemd-run invocation errors. Timer and OnFailure compete for one durable claim; no second rollback after claim or terminal outcome. Collect cannot collect armed/claimed. Re-arm requires no active/uncollected outcome.

```mermaid
flowchart TD
    start((START))
    n0["Absent (conceptual)"]
    n1["armed"]
    n2["claimed"]
    n3["cancelled"]
    n4["failed"]
    n5["completed"]
    n6["collected"]
    start --> n0
    n0 -->|"E1: persist armed before systemd timer"| n1
    n0 -->|"E2: early failure hook may claim before arm"| n2
    n1 -->|"E3: timer or failure hook with command match"| n2
    n1 -->|"E4: stop timer; check service before and after"| n3
    n1 -->|"E5: cancel observes failed rollback service"| n4
    n1 -->|"E6: systemd-run returns nonzero, remove record"| n0
    n2 -->|"E7: rollback command exits zero"| n5
    n2 -->|"E8: rollback exits nonzero"| n4
    n5 -->|"E9: collect terminal outcome"| n6
    n4 -->|"E10: collect terminal outcome"| n6
    n3 -->|"E11: collect cancelled outcome"| n6
    n3 -->|"E12: re-arm after checks"| n1
    n6 -->|"E13: re-arm after checks"| n1
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3,n4,n5,n6 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0 inferred
```

**Transition evidence**

- E1 — persist armed before systemd timer: [`go/cmd/nas-v2/guard.go:228`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L228)
- E2 — early failure hook may claim before arm: [`go/cmd/nas-v2/guard.go:379`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L379)
- E3 — timer or failure hook with command match: [`go/cmd/nas-v2/guard.go:402`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L402)
- E4 — stop timer; check service before and after: [`go/cmd/nas-v2/guard.go:326`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L326)
- E5 — cancel observes failed rollback service: [`go/cmd/nas-v2/guard.go:299`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L299)
- E6 — systemd-run returns nonzero, remove record: [`go/cmd/nas-v2/guard.go:269`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L269)
- E7 — rollback command exits zero: [`go/cmd/nas-v2/guard.go:420`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L420)
- E8 — rollback exits nonzero: [`go/cmd/nas-v2/guard.go:422`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L422)
- E9 — collect terminal outcome: [`go/cmd/nas-v2/guard.go:455`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L455)
- E10 — collect terminal outcome: [`go/cmd/nas-v2/guard.go:455`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L455)
- E11 — collect cancelled outcome: [`go/cmd/nas-v2/guard.go:455`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L455)
- E12 — re-arm after checks: [`go/cmd/nas-v2/guard.go:228`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L228)
- E13 — re-arm after checks: [`go/cmd/nas-v2/guard.go:228`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L228)

## V2-01 Desired-state editor and revision admission

**IMPLICIT — optimistic concurrency workflow**

- **State owner:** `nas-v2 editor + authority flock`
- **Representation:** services.yaml bytes, revision digest, effective validation
- **Semantics:** Mode policy change is V2-02. Editor success means desired authority was written, not generation published or services started. Reconciliation uses a distinct guarded transaction.

```mermaid
flowchart TD
    start((START))
    n0["Read desired snapshot"]
    n1["Edit candidate"]
    n2["Validate / optimistic write"]
    n3["Rejected"]
    n4["Desired document updated"]
    start --> n0
    n0 -->|"E1: parse desired and edit modes or replace input"| n1
    n0 -->|"E2: whole-document replacement"| n1
    n1 -->|"E3: writeDesiredState checks revision"| n2
    n2 -->|"E4: expected revision or validation fails"| n3
    n2 -->|"E5: write under authority lock"| n4
    n4 -->|"E6: next edit"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4 inferred
```

**Transition evidence**

- E1 — parse desired and edit modes or replace input: [`go/cmd/nas-v2/editor.go:198`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L198)
- E2 — whole-document replacement: [`go/cmd/nas-v2/editor.go:258`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L258)
- E3 — writeDesiredState checks revision: [`go/cmd/nas-v2/editor.go:46`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L46)
- E4 — expected revision or validation fails: [`go/cmd/nas-v2/editor.go:60`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L60)
- E5 — write under authority lock: [`go/cmd/nas-v2/editor.go:63`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L63), [`go/cmd/nas-v2/editor.go:55`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L55)
- E6 — next edit: [`go/cmd/nas-v2/editor.go:25`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L25)

## V2-02 Managed service desired mode

**EXPLICIT — explicit policy state (not runtime FSM)**

- **State owner:** `applyModeToYAML`
- **Representation:** enabled, workload.activation and kind; command labels off/on-demand/always
- **Semantics:** All modes may be requested directly (no mandatory intermediate state). off retains workload activation; always changes daemon activation to persistent; non-daemon always only enables. on-demand requires daemon with positive idleSeconds. This is desired state only; runtime states are separate.

```mermaid
flowchart TD
    start((START))
    n0["Existing desired mode"]
    n1["off"]
    n2["always"]
    n3["on-demand"]
    n4["Rejected"]
    start --> n0
    n0 -->|"E1: set off; enabled=false"| n1
    n0 -->|"E2: set always; enable; daemon persistent"| n2
    n0 -->|"E3: daemon with positive idleSeconds"| n3
    n0 -->|"E4: invalid mode or unsupported on-demand"| n4
    n1 -->|"E5: valid set always"| n2
    n2 -->|"E6: valid set off"| n1
    n3 -->|"E7: valid set off"| n1
    n2 -->|"E8: eligible daemon"| n3
    n1 -->|"E9: eligible daemon"| n3
    n3 -->|"E10: valid set always"| n2
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n4 inferred
```

**Transition evidence**

- E1 — set off; enabled=false: [`go/cmd/nas-v2/editor.go:184`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L184)
- E2 — set always; enable; daemon persistent: [`go/cmd/nas-v2/editor.go:165`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L165)
- E3 — daemon with positive idleSeconds: [`go/cmd/nas-v2/editor.go:176`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L176)
- E4 — invalid mode or unsupported on-demand: [`go/cmd/nas-v2/editor.go:169`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L169)
- E5 — valid set always: [`go/cmd/nas-v2/editor.go:163`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L163)
- E6 — valid set off: [`go/cmd/nas-v2/editor.go:162`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L162)
- E7 — valid set off: [`go/cmd/nas-v2/editor.go:162`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L162)
- E8 — eligible daemon: [`go/cmd/nas-v2/editor.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L167)
- E9 — eligible daemon: [`go/cmd/nas-v2/editor.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L167)
- E10 — valid set always: [`go/cmd/nas-v2/editor.go:163`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/editor.go#L163)

## V2-03 Reconciliation queue

**IMPLICIT — level-triggered distributed controller**

- **State owner:** `systemd paths + marker + history ack`
- **Representation:** desired file, ready, reconcile.pending, systemd unit activity
- **Semantics:** One edit can be coalesced with others. Dirty unit checks readiness under secrets lock. Pending marker is acknowledged only if desired bytes still equal compiled commit. A newer edit retains marker and triggers follow-up.

```mermaid
flowchart TD
    start((START))
    n0["Clean / no pending"]
    n1["Pending"]
    n2["Reconcile running"]
    n3["Recovery / retry"]
    start --> n0
    n0 -->|"E1: desired file changed; ready under secrets lock"| n1
    n0 -->|"E2: desired change while not ready; no touch"| n0
    n1 -->|"E3: PathExists triggers oneshot"| n2
    n2 -->|"E4: additional desired edit keeps pending present"| n2
    n2 -->|"E5: mark applied + ack exact compiled revision"| n0
    n2 -->|"E6: desired changed while applying; ack leaves marker"| n1
    n2 -->|"E7: failure hook/timer invokes rollback script"| n3
    n3 -->|"E8: restore-applied result then restart"| n2
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3 inferred
```

**Transition evidence**

- E1 — desired file changed; ready under secrets lock: [`modules/nas/config/managed-services-transactions.nix:179`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L179)
- E2 — desired change while not ready; no touch: [`modules/nas/config/managed-services-transactions.nix:179`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L179)
- E3 — PathExists triggers oneshot: [`modules/nas/config/managed-services-transactions.nix:197`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L197)
- E4 — additional desired edit keeps pending present: [`modules/nas/config/managed-services-transactions.nix:192`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L192)
- E5 — mark applied + ack exact compiled revision: [`go/cmd/nas-v2/history.go:297`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L297)
- E6 — desired changed while applying; ack leaves marker: [`go/cmd/nas-v2/history.go:286`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L286)
- E7 — failure hook/timer invokes rollback script: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E8 — restore-applied result then restart: [`modules/nas/config/managed-services-transactions.nix:102`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L102)

## V2-04 Guarded desired-to-runtime apply

**IMPLICIT — distributed compensating transaction**

- **State owner:** `Nix reconcile preStart / Go compiler / postStart`
- **Representation:** guard marker, Git refs, generation link, native subsystem state
- **Semantics:** This is the production orchestrator across V2-05 to V2-10. Authentik projection is separate (V2-11). PreStart must establish rollback baseline, budget and guard. Caddy reload when already active; optional network/firewall phases; rollback restores/reprojects prior desired but protects newer edits. Failure before successful arming may have no guard; dependency failure before preStart does not count as an apply transaction.

```mermaid
flowchart TD
    start((START))
    n0["Pending invocation"]
    n1["Baseline and budget"]
    n2["Guard armed"]
    n3["Compile + select generation"]
    n4["Native network (optional)"]
    n5["Native firewall (optional)"]
    n6["Native systemd reconcile"]
    n7["Caddy active reload or skip"]
    n8["Mark applied"]
    n9["Acknowledge pending"]
    n10["Guard cancelled"]
    n11["Completed"]
    n12["Rollback claimed"]
    n13["Reproject prior or newer desired"]
    n14["Recovery failed"]
    start --> n0
    n0 -->|"E1: history bootstrap; calculate budget"| n1
    n1 -->|"E2: durable record + transient timer"| n2
    n2 -->|"E3: execute Go apply script"| n3
    n3 -->|"E4: postStart uses compiled commit"| n4
    n4 -->|"E5: nmstate optional call"| n5
    n5 -->|"E6: firewall optional call"| n6
    n6 -->|"E7: systemd reconcile completed"| n7
    n7 -->|"E8: if Caddy active reload completed"| n8
    n8 -->|"E9: ack matching desired bytes"| n9
    n9 -->|"E10: cancel after mark/ack"| n10
    n10 -->|"E11: clear guard current + previous applied"| n11
    n2 -->|"E12: timer expires or failure"| n12
    n3 -->|"E13: failure or deadline"| n12
    n4 -->|"E14: failure or deadline"| n12
    n5 -->|"E15: failure or deadline"| n12
    n6 -->|"E16: failure or deadline"| n12
    n7 -->|"E17: failure or deadline"| n12
    n8 -->|"E18: failure before cancellation"| n12
    n9 -->|"E19: cancel fails or guard already claimed"| n12
    n12 -->|"E20: stop owner, restore-applied; restart"| n13
    n12 -->|"E21: restore-applied fails closed"| n14
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10,n11,n12,n13,n14 inferred
```

**Transition evidence**

- E1 — history bootstrap; calculate budget: [`modules/nas/config/managed-services-transactions.nix:209`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L209)
- E2 — durable record + transient timer: [`modules/nas/config/managed-services-transactions.nix:225`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L225)
- E3 — execute Go apply script: [`modules/nas/config/managed-services.nix:197`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services.nix#L197), [`go/cmd/nas-v2/apply.go:512`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L512)
- E4 — postStart uses compiled commit: [`modules/nas/config/managed-services-transactions.nix:257`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L257)
- E5 — nmstate optional call: [`modules/nas/config/managed-services-transactions.nix:260`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L260)
- E6 — firewall optional call: [`modules/nas/config/managed-services-transactions.nix:263`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L263)
- E7 — systemd reconcile completed: [`modules/nas/config/managed-services-transactions.nix:265`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L265)
- E8 — if Caddy active reload completed: [`modules/nas/config/managed-services-transactions.nix:278`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L278)
- E9 — ack matching desired bytes: [`modules/nas/config/managed-services-transactions.nix:283`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L283)
- E10 — cancel after mark/ack: [`go/cmd/nas-v2/guard.go:326`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L326), [`modules/nas/config/managed-services-transactions.nix:111`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L111)
- E11 — clear guard current + previous applied: [`modules/nas/config/managed-services-transactions.nix:294`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L294)
- E12 — timer expires or failure: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E13 — failure or deadline: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E14 — failure or deadline: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E15 — failure or deadline: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E16 — failure or deadline: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E17 — failure or deadline: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E18 — failure before cancellation: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E19 — cancel fails or guard already claimed: [`modules/nas/config/managed-services-transactions.nix:236`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L236)
- E20 — stop owner, restore-applied; restart: [`modules/nas/config/managed-services-transactions.nix:102`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L102)
- E21 — restore-applied fails closed: [`modules/nas/config/managed-services-transactions.nix:95`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L95)

## V2-05 Desired Git history

**IMPLICIT — persistent revision protocol**

- **State owner:** `nas-v2 desiredHistory`
- **Representation:** refs/heads/main (private history repository), refs/nas/applied, refs/nas/previous-applied, worktree
- **Semantics:** State is a tuple of revisions, not a finite persisted status. Mark may move applied and preserve previous; clear only after guard cancellation. Failed revision matching applied may restore previous; never clobber newer desired edit.

```mermaid
flowchart TD
    start((START))
    n0["No history"]
    n1["Bootstrap baseline"]
    n2["Desired recorded / pending"]
    n3["Applied / settled"]
    n4["Applied with previous"]
    n5["Rollback revision recorded"]
    n6["Newer edit retained"]
    start --> n0
    n0 -->|"E1: create desired and applied together"| n1
    n1 -->|"E2: record exact desired snapshot"| n2
    n3 -->|"E3: new desired snapshot"| n2
    n2 -->|"E4: mark exact verified revision"| n4
    n4 -->|"E5: repeat mark same revision retains previous"| n4
    n4 -->|"E6: clear previous after successful guard cancellation"| n3
    n2 -->|"E7: restore-applied for failed revision"| n5
    n4 -->|"E8: failed equals applied; target previous"| n5
    n2 -->|"E9: mismatched failed commit/current worktree protected"| n6
    n5 -->|"E10: reproject restored desired bytes"| n2
    n6 -->|"E11: reproject newer edit"| n2
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6 inferred
```

**Transition evidence**

- E1 — create desired and applied together: [`go/cmd/nas-v2/history.go:202`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L202)
- E2 — record exact desired snapshot: [`go/cmd/nas-v2/history.go:216`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L216)
- E3 — new desired snapshot: [`go/cmd/nas-v2/history.go:216`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L216)
- E4 — mark exact verified revision: [`go/cmd/nas-v2/history.go:270`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L270)
- E5 — repeat mark same revision retains previous: [`go/cmd/nas-v2/history.go:265`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L265)
- E6 — clear previous after successful guard cancellation: [`go/cmd/nas-v2/history.go:278`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L278)
- E7 — restore-applied for failed revision: [`go/cmd/nas-v2/history.go:315`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L315)
- E8 — failed equals applied; target previous: [`go/cmd/nas-v2/history.go:346`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L346)
- E9 — mismatched failed commit/current worktree protected: [`go/cmd/nas-v2/history.go:337`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/history.go#L337)
- E10 — reproject restored desired bytes: [`modules/nas/config/managed-services-transactions.nix:102`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L102)
- E11 — reproject newer edit: [`modules/nas/config/managed-services-transactions.nix:102`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-transactions.nix#L102)

## V2-06 Generation publication

**IMPLICIT — immutable artifact lifecycle**

- **State owner:** `nas-v2 managedApply.publish / generationPublication`
- **Representation:** generation directories, sealed files, compatibility symlinks and current symlink
- **Semantics:** A selected generation is immutable by convention and seal. Selection is not native apply success. Failure after symlink operation but before directory sync may leave selected candidate; cleanup explicitly avoids discarding selected directory.

```mermaid
flowchart TD
    start((START))
    n0["Unallocated"]
    n1["Reserved candidate"]
    n2["Projection written"]
    n3["Sealed candidate"]
    n4["Stable aliases installed"]
    n5["Current selected"]
    n6["Discarded if not selected"]
    n7["Retained old generation"]
    n8["Pruned"]
    start --> n0
    n0 -->|"E1: reserve revision-keyed generation directory"| n1
    n1 -->|"E2: unpublished bundle writes candidate only"| n2
    n2 -->|"E3: seal + sync generation directory"| n3
    n3 -->|"E4: compatibility links traverse current"| n4
    n4 -->|"E5: recheck authority digest; atomic current link"| n5
    n1 -->|"E6: defer on failed publication"| n6
    n2 -->|"E7: error/cancel"| n6
    n3 -->|"E8: publication error"| n6
    n4 -->|"E9: authority mismatch or selection failure; check current"| n6
    n5 -->|"E10: later selection changes current"| n7
    n7 -->|"E11: retention pass, never current"| n8
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8 inferred
```

**Transition evidence**

- E1 — reserve revision-keyed generation directory: [`go/cmd/nas-v2/apply.go:427`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L427)
- E2 — unpublished bundle writes candidate only: [`go/cmd/nas-v2/apply.go:442`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L442)
- E3 — seal + sync generation directory: [`go/cmd/nas-v2/generation.go:261`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/generation.go#L261)
- E4 — compatibility links traverse current: [`go/cmd/nas-v2/generation.go:286`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/generation.go#L286)
- E5 — recheck authority digest; atomic current link: [`go/cmd/nas-v2/generation.go:300`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/generation.go#L300)
- E6 — defer on failed publication: [`go/cmd/nas-v2/apply.go:435`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L435)
- E7 — error/cancel: [`go/cmd/nas-v2/apply.go:435`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L435)
- E8 — publication error: [`go/cmd/nas-v2/apply.go:435`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L435)
- E9 — authority mismatch or selection failure; check current: [`go/cmd/nas-v2/apply.go:434`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L434)
- E10 — later selection changes current: [`go/cmd/nas-v2/generation.go:300`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/generation.go#L300)
- E11 — retention pass, never current: [`go/cmd/nas-v2/apply.go:467`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/apply.go#L467)

## V2-07 Projection file bundle

**EXPLICIT — explicit phase labels + implicit entry transitions**

- **State owner:** `v2apply.applyBundle / run`
- **Representation:** Phase constants; entry.staged, backup, applied; Unpublished flag
- **Semantics:** Phase is a checkpoint/error label, not persisted field or typestate. Live bundle rollback restores only applied entries in reverse. Unpublished failure skips rollback; outer generation discard is responsible. Cleanup can return error after commit.

```mermaid
flowchart TD
    start((START))
    n0["Request prepared (conceptual)"]
    n1["staging"]
    n2["apply"]
    n3["verification"]
    n4["commit"]
    n5["Cleanup (conceptual)"]
    n6["rollback"]
    n7["Returned outcome (conceptual)"]
    start --> n0
    n0 -->|"E1: validate entries and roots; stage paths"| n1
    n1 -->|"E2: changed list equals approved plan"| n2
    n2 -->|"E3: install/remove; verify contents and modes"| n3
    n3 -->|"E4: sync changed directories"| n4
    n4 -->|"E5: return commit result"| n5
    n1 -->|"E6: failure on live bundle"| n6
    n2 -->|"E7: failure on live bundle"| n6
    n3 -->|"E8: failure on live bundle"| n6
    n4 -->|"E9: failure on live bundle"| n6
    n6 -->|"E10: restore attempted in reverse; aggregate errors"| n5
    n1 -->|"E11: unpublished failure; no live rollback"| n5
    n2 -->|"E12: unpublished failure"| n5
    n3 -->|"E13: unpublished failure"| n5
    n4 -->|"E14: unpublished failure"| n5
    n5 -->|"E15: join primary/rollback/cleanup errors"| n7
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3,n4,n6 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n5,n7 inferred
```

**Transition evidence**

- E1 — validate entries and roots; stage paths: [`go/internal/v2apply/bundle.go:133`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L133)
- E2 — changed list equals approved plan: [`go/internal/v2apply/bundle.go:159`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L159)
- E3 — install/remove; verify contents and modes: [`go/internal/v2apply/bundle.go:173`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L173)
- E4 — sync changed directories: [`go/internal/v2apply/bundle.go:196`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L196)
- E5 — return commit result: [`go/internal/v2apply/bundle.go:203`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L203)
- E6 — failure on live bundle: [`go/internal/v2apply/bundle.go:111`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L111)
- E7 — failure on live bundle: [`go/internal/v2apply/bundle.go:111`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L111)
- E8 — failure on live bundle: [`go/internal/v2apply/bundle.go:111`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L111)
- E9 — failure on live bundle: [`go/internal/v2apply/bundle.go:111`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L111)
- E10 — restore attempted in reverse; aggregate errors: [`go/internal/v2apply/bundle.go:112`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L112)
- E11 — unpublished failure; no live rollback: [`go/internal/v2apply/bundle.go:115`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L115)
- E12 — unpublished failure: [`go/internal/v2apply/bundle.go:115`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L115)
- E13 — unpublished failure: [`go/internal/v2apply/bundle.go:115`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L115)
- E14 — unpublished failure: [`go/internal/v2apply/bundle.go:115`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L115)
- E15 — join primary/rollback/cleanup errors: [`go/internal/v2apply/bundle.go:115`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2apply/bundle.go#L115)

## V2-08 Systemd / Quadlet native apply

**IMPLICIT — compensating native transaction**

- **State owner:** `nas-v2 systemdTransaction`
- **Representation:** reconcilePlan, initial live snapshot, links, activated/disrupted sets, stateCommitAttempted, reconcile state file
- **Semantics:** No persisted phase field. Plan/noop and snapshot errors occur before apply; rollback only after applyChanges failure. Transient session termination can be irreversible; rollback reports manual recovery. Expected inactive unit recovery runs after commit, outside transaction.

```mermaid
flowchart TD
    start((START))
    n0["Plan"]
    n1["Noop / committed topology"]
    n2["Snapshot"]
    n3["Rejected"]
    n4["Stop affected units"]
    n5["Install / remove links"]
    n6["Reload daemon if needed"]
    n7["Restart and start owners"]
    n8["Run readiness gates"]
    n9["Commit reconciled state"]
    n10["Postcommit recovery"]
    n11["Rollback"]
    n12["Failed but restored"]
    n13["Manual recovery required"]
    n14["Returned committed outcome"]
    start --> n0
    n0 -->|"E1: plan.noop"| n1
    n0 -->|"E2: changed plan"| n2
    n0 -->|"E3: planning error"| n3
    n2 -->|"E4: snapshot error"| n3
    n2 -->|"E5: snapshot succeeded"| n4
    n4 -->|"E6: stop succeeded"| n5
    n5 -->|"E7: topology changed"| n6
    n6 -->|"E8: link changes accepted"| n7
    n7 -->|"E9: verify changed/started owners"| n8
    n8 -->|"E10: serialize next state"| n9
    n9 -->|"E11: state write succeeded"| n10
    n1 -->|"E12: queue expected inactive"| n10
    n4 -->|"E13: error"| n11
    n5 -->|"E14: error"| n11
    n6 -->|"E15: error"| n11
    n7 -->|"E16: error"| n11
    n8 -->|"E17: error"| n11
    n9 -->|"E18: state write fails"| n11
    n11 -->|"E19: restore links, prior states and commit bytes; original failure"| n12
    n11 -->|"E20: failure or disrupted session"| n13
    n10 -->|"E21: queue result is diagnostics, not rollback"| n14
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10,n11,n12,n13,n14 inferred
```

**Transition evidence**

- E1 — plan.noop: [`go/cmd/nas-v2/systemd_reconcile.go:903`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L903)
- E2 — changed plan: [`go/cmd/nas-v2/systemd_reconcile.go:911`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L911)
- E3 — planning error: [`go/cmd/nas-v2/systemd_reconcile.go:899`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L899)
- E4 — snapshot error: [`go/cmd/nas-v2/systemd_reconcile.go:911`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L911)
- E5 — snapshot succeeded: [`go/cmd/nas-v2/systemd_reconcile.go:700`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L700)
- E6 — stop succeeded: [`go/cmd/nas-v2/systemd_reconcile.go:707`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L707)
- E7 — topology changed: [`go/cmd/nas-v2/systemd_reconcile.go:711`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L711)
- E8 — link changes accepted: [`go/cmd/nas-v2/systemd_reconcile.go:724`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L724)
- E9 — verify changed/started owners: [`go/cmd/nas-v2/systemd_reconcile.go:738`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L738)
- E10 — serialize next state: [`go/cmd/nas-v2/systemd_reconcile.go:749`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L749)
- E11 — state write succeeded: [`go/cmd/nas-v2/systemd_reconcile.go:761`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L761)
- E12 — queue expected inactive: [`go/cmd/nas-v2/systemd_reconcile.go:905`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L905)
- E13 — error: [`go/cmd/nas-v2/systemd_reconcile.go:916`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L916)
- E14 — error: [`go/cmd/nas-v2/systemd_reconcile.go:916`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L916)
- E15 — error: [`go/cmd/nas-v2/systemd_reconcile.go:916`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L916)
- E16 — error: [`go/cmd/nas-v2/systemd_reconcile.go:916`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L916)
- E17 — error: [`go/cmd/nas-v2/systemd_reconcile.go:916`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L916)
- E18 — state write fails: [`go/cmd/nas-v2/systemd_reconcile.go:916`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L916)
- E19 — restore links, prior states and commit bytes; original failure: [`go/cmd/nas-v2/systemd_reconcile.go:894`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L894)
- E20 — failure or disrupted session: [`go/cmd/nas-v2/systemd_reconcile.go:892`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L892)
- E21 — queue result is diagnostics, not rollback: [`go/cmd/nas-v2/systemd_reconcile.go:762`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L762)

## V2-09 Expected inactive workload recovery

**IMPLICIT — bounded asynchronous recovery controller**

- **State owner:** `queueExpectedUnits`
- **Representation:** expected unit set, readiness owners, exclude set, systemd observed states, deadline
- **Semantics:** A post-commit recovery queue, not health guarantee. Failed, activating, unknown, budget-expired, excluded and readiness-gate entries are not started by this loop. Queued means systemctl --no-block accepted, not running.

```mermaid
flowchart TD
    start((START))
    n0["Candidate expected owner"]
    n1["Skipped"]
    n2["Skipped with diagnostic"]
    n3["Start requested"]
    n4["Queued"]
    n5["Next observation (not verified running)"]
    start --> n0
    n0 -->|"E1: gate or excluded"| n1
    n0 -->|"E2: budget exhausted or state unavailable"| n2
    n0 -->|"E3: active/reloading/refreshing; other noninactive states diagnostic"| n1
    n0 -->|"E4: inactive owner + readiness gates"| n3
    n3 -->|"E5: native systemctl accepted"| n4
    n3 -->|"E6: error or nonzero exit"| n2
    n4 -->|"E7: return queue outcome"| n5
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5 inferred
```

**Transition evidence**

- E1 — gate or excluded: [`go/cmd/nas-v2/systemd_reconcile.go:523`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L523)
- E2 — budget exhausted or state unavailable: [`go/cmd/nas-v2/systemd_reconcile.go:527`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L527)
- E3 — active/reloading/refreshing; other noninactive states diagnostic: [`go/cmd/nas-v2/systemd_reconcile.go:535`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L535)
- E4 — inactive owner + readiness gates: [`go/cmd/nas-v2/systemd_reconcile.go:543`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L543)
- E5 — native systemctl accepted: [`go/cmd/nas-v2/systemd_reconcile.go:557`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L557)
- E6 — error or nonzero exit: [`go/cmd/nas-v2/systemd_reconcile.go:554`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L554)
- E7 — return queue outcome: [`go/cmd/nas-v2/systemd_reconcile.go:559`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L559)

## V2-10 Native nmstate network projection

**IMPLICIT — native reconciliation workflow**

- **State owner:** `nas-v2 reconcileVLANs / nmstatectl`
- **Representation:** desired/current interface list, stale owned interface names
- **Semantics:** Native nmstate apply owns VLAN/VRF state. Appends stale owned VRF then VLAN as absent; error returns to outer V2-04. Does not itself verify via separate read-back or implement undo.

```mermaid
flowchart TD
    start((START))
    n0["Current native topology"]
    n1["Read nmstate"]
    n2["Apply nmstate"]
    n3["Outer failure"]
    n4["Applied"]
    start --> n0
    n0 -->|"E1: compile desired and query current"| n1
    n1 -->|"E2: append stale owned interfaces absent; VRF first"| n2
    n2 -->|"E3: native apply error"| n3
    n2 -->|"E4: native nmstate apply returns success"| n4
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4 inferred
```

**Transition evidence**

- E1 — compile desired and query current: [`go/cmd/nas-v2/nmstate.go:182`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/nmstate.go#L182)
- E2 — append stale owned interfaces absent; VRF first: [`go/cmd/nas-v2/nmstate.go:199`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/nmstate.go#L199)
- E3 — native apply error: [`go/cmd/nas-v2/nmstate.go:207`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/nmstate.go#L207)
- E4 — native nmstate apply returns success: [`go/cmd/nas-v2/nmstate.go:211`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/nmstate.go#L211)

## V2-11 Authentik blueprint convergence

**IMPLICIT — bounded persistent reconciliation**

- **State owner:** `nas-v2-authentik-blueprint-apply + Python importer`
- **Representation:** selected generation, staged blueprint, ownership manifests, upstream DB
- **Semantics:** This is independent of V2 applied ref. Generation read is pinned per attempt, possible object ownership recorded before import. Native importer must succeed; successful import commits manifest; new generation triggers retry up to 3. Earlier successful intermediate generation may have committed objects; no total rollback on this loop.

```mermaid
flowchart TD
    start((START))
    n0["Generation selected"]
    n1["Generate plan"]
    n2["Publish blueprint"]
    n3["Import upstream"]
    n4["Commit ownership"]
    n5["Converged"]
    n6["Retry"]
    n7["Failed"]
    start --> n0
    n0 -->|"E1: read current; generate blueprint and next manifest"| n1
    n1 -->|"E2: staged input installed"| n2
    n2 -->|"E3: native importer with checked result"| n3
    n3 -->|"E4: import successful"| n4
    n4 -->|"E5: generation still selected"| n5
    n4 -->|"E6: new generation observed"| n6
    n3 -->|"E7: transient import failure"| n6
    n6 -->|"E8: attempt below limit"| n1
    n6 -->|"E9: three attempts exhausted"| n7
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7 inferred
```

**Transition evidence**

- E1 — read current; generate blueprint and next manifest: [`modules/nas/config/managed-services-authentik-blueprint.nix:37`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L37)
- E2 — staged input installed: [`modules/nas/config/managed-services-authentik-blueprint.nix:46`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L46)
- E3 — native importer with checked result: [`modules/nas/config/managed-services-authentik-blueprint.nix:57`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L57)
- E4 — import successful: [`modules/nas/config/managed-services-authentik-blueprint.nix:59`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L59)
- E5 — generation still selected: [`modules/nas/config/managed-services-authentik-blueprint.nix:62`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L62)
- E6 — new generation observed: [`modules/nas/config/managed-services-authentik-blueprint.nix:62`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L62)
- E7 — transient import failure: [`modules/nas/config/managed-services-authentik-blueprint.nix:66`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L66)
- E8 — attempt below limit: [`modules/nas/config/managed-services-authentik-blueprint.nix:36`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L36)
- E9 — three attempts exhausted: [`modules/nas/config/managed-services-authentik-blueprint.nix:70`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L70)

## V2-12 On-demand daemon activation

**IMPLICIT — systemd/socket lifecycle (native delegated)**

- **State owner:** `generated owner, socket, socket proxy and readiness gate`
- **Representation:** systemd ActiveState; socket request; proxyd idle timeout
- **Semantics:** Per eligible route. Socket is gated by ready marker and PartOf protected target. Owner StopWhenUnneeded can stop when no consumers remain; more than one proxy/dependency may keep it active. No local FSM enum.

```mermaid
flowchart TD
    start((START))
    n0["Socket unavailable"]
    n1["Listening / owner idle"]
    n2["Activation queued"]
    n3["Owner / gate starting"]
    n4["Proxy active / serving"]
    n5["Failed"]
    n6["Proxy idle-exit"]
    n7["Listening / owner still active"]
    start --> n0
    n0 -->|"E1: target and ready conditions; socket starts"| n1
    n1 -->|"E2: incoming connection triggers socket Service"| n2
    n2 -->|"E3: proxy Requires and After owner and optional readiness"| n3
    n3 -->|"E4: native dependencies satisfy"| n4
    n3 -->|"E5: dependency/readiness failure"| n5
    n4 -->|"E6: configured idle timeout"| n6
    n6 -->|"E7: owner unneeded stops where projected"| n1
    n6 -->|"E8: other dependency still needs owner"| n7
    n7 -->|"E9: new socket request"| n2
    n1 -->|"E10: protected target stops"| n0
    n4 -->|"E11: target stops socket and proxy PartOf"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7 inferred
```

**Transition evidence**

- E1 — target and ready conditions; socket starts: [`go/cmd/nas-v2/activation.go:115`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L115)
- E2 — incoming connection triggers socket Service: [`go/cmd/nas-v2/activation.go:123`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L123)
- E3 — proxy Requires and After owner and optional readiness: [`go/cmd/nas-v2/activation.go:134`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L134)
- E4 — native dependencies satisfy: [`go/cmd/nas-v2/activation.go:140`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L140)
- E5 — dependency/readiness failure: [`go/cmd/nas-v2/activation.go:134`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L134)
- E6 — configured idle timeout: [`go/cmd/nas-v2/activation.go:140`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L140)
- E7 — owner unneeded stops where projected: [`go/cmd/nas-v2/systemd_projection.go:121`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_projection.go#L121)
- E8 — other dependency still needs owner: [`go/cmd/nas-v2/systemd_projection.go:121`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_projection.go#L121)
- E9 — new socket request: [`go/cmd/nas-v2/activation.go:123`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L123)
- E10 — protected target stops: [`go/cmd/nas-v2/activation.go:114`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L114)
- E11 — target stops socket and proxy PartOf: [`go/cmd/nas-v2/activation.go:136`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/activation.go#L136)

## V2-13 Scheduled managed job

**IMPLICIT — systemd timer and oneshot lifecycle (native delegated)**

- **State owner:** `generated workload job timer + owner`
- **Representation:** enabled policy, timer schedule and systemd job/owner state
- **Semantics:** Timer trigger is native; a job can be started manually as well. Persistent timer semantics are systemd-owned. Job completion/failed unit states are not daemon Running/Sleeping. No full external systemd FSM claimed. The exact next trigger/retry semantics are delegated to systemd; the graph models the repository-generated timer/owner interface only.

```mermaid
flowchart TD
    start((START))
    n0["Disabled / timer absent"]
    n1["Timer armed"]
    n2["Job queued"]
    n3["Job running"]
    n4["Job complete"]
    n5["Job failed"]
    start --> n0
    n0 -->|"E1: enabled job schedule projected"| n1
    n1 -->|"E2: timer targets owner"| n2
    n1 -->|"E3: manual unit start"| n2
    n2 -->|"E4: systemd timer points at owner; execution native"| n3
    n3 -->|"E5: oneshot exits successfully"| n4
    n3 -->|"E6: oneshot nonzero"| n5
    n4 -->|"E7: next schedule"| n1
    n5 -->|"E8: next schedule (native policy)"| n1
    n1 -->|"E9: disabled owner/projected stop"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5 inferred
```

**Transition evidence**

- E1 — enabled job schedule projected: [`go/cmd/nas-v2/systemd_workloads.go:420`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go#L420)
- E2 — timer targets owner: [`go/cmd/nas-v2/systemd_workloads.go:420`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go#L420)
- E3 — manual unit start: [`go/internal/cockpitapi/actions.go:71`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/actions.go#L71)
- E4 — systemd timer points at owner; execution native: [`go/cmd/nas-v2/systemd_workloads.go:410`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go#L410)
- E5 — oneshot exits successfully: [`go/cmd/nas-v2/systemd_workloads.go:333`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go#L333)
- E6 — oneshot nonzero: [`go/cmd/nas-v2/systemd_workloads.go:333`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go#L333)
- E7 — next schedule: [`go/cmd/nas-v2/systemd_workloads.go:420`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go#L420)
- E8 — next schedule (native policy): [`go/cmd/nas-v2/systemd_workloads.go:420`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_workloads.go#L420)
- E9 — disabled owner/projected stop: [`go/cmd/nas-v2/systemd_projection.go:444`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_projection.go#L444)

## V2-14 Session container instance

**IMPLICIT — native transient resource lifecycle**

- **State owner:** `nas-v2 session + systemd-run + Podman`
- **Representation:** per-instance unit and container names; transient target membership
- **Semantics:** Session instance is not a persistent managed daemon. Native unit --collect, Restart=no, podman run --rm; stop-instance/restart stop unit then cleanup container; restart only accepted prior exit status. Reconcile rollback cannot recreate destroyed sessions.

```mermaid
flowchart TD
    start((START))
    n0["Absent"]
    n1["Launching"]
    n2["Running"]
    n3["Failed"]
    n4["Stopped / collected"]
    n5["Stopping"]
    n6["Cleanup"]
    start --> n0
    n0 -->|"E1: validated descriptor/instance; systemd-run"| n1
    n1 -->|"E2: transient unit executes podman run"| n2
    n1 -->|"E3: native command fails"| n3
    n2 -->|"E4: normal exit, podman --rm + unit collect"| n4
    n2 -->|"E5: stop-instance or restart"| n5
    n2 -->|"E6: target stop propagates PartOf"| n5
    n5 -->|"E7: systemctl stop then podman rm"| n6
    n6 -->|"E8: stop-instance returns or normal cleanup"| n0
    n6 -->|"E9: restart with accepted exit status"| n1
    n6 -->|"E10: command failure returned"| n3
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6 inferred
```

**Transition evidence**

- E1 — validated descriptor/instance; systemd-run: [`go/cmd/nas-v2/session.go:261`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L261)
- E2 — transient unit executes podman run: [`go/cmd/nas-v2/session.go:195`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L195)
- E3 — native command fails: [`go/cmd/nas-v2/session.go:261`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L261)
- E4 — normal exit, podman --rm + unit collect: [`go/cmd/nas-v2/session.go:189`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L189)
- E5 — stop-instance or restart: [`go/cmd/nas-v2/session.go:241`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L241)
- E6 — target stop propagates PartOf: [`go/cmd/nas-v2/session.go:192`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L192)
- E7 — systemctl stop then podman rm: [`go/cmd/nas-v2/session.go:246`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L246)
- E8 — stop-instance returns or normal cleanup: [`go/cmd/nas-v2/session.go:253`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L253)
- E9 — restart with accepted exit status: [`go/cmd/nas-v2/session.go:253`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L253)
- E10 — command failure returned: [`go/cmd/nas-v2/session.go:248`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/session.go#L248)

## V2-15 Readiness gate polling

**IMPLICIT — bounded retry workflow**

- **State owner:** `nas-v2 readinessDescriptor.wait`
- **Representation:** validated probe descriptors, context deadline, all-probes result
- **Semantics:** Probe all in sequence; waits and retries until every probe true within deadline. Service startups depend on gate; readiness is observation at one point, not continuous proof.

```mermaid
flowchart TD
    start((START))
    n0["Descriptor received"]
    n1["Rejected"]
    n2["Probing"]
    n3["Ready"]
    n4["Waiting"]
    n5["Timed out or cancelled"]
    start --> n0
    n0 -->|"E1: invalid timeout, interval, empty or bad probe"| n1
    n0 -->|"E2: validated; deadline started"| n2
    n2 -->|"E3: all probes pass and context still valid"| n3
    n2 -->|"E4: any probe fails"| n4
    n4 -->|"E5: interval elapsed before deadline"| n2
    n2 -->|"E6: deadline or parent cancellation"| n5
    n4 -->|"E7: deadline or parent cancellation"| n5
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5 inferred
```

**Transition evidence**

- E1 — invalid timeout, interval, empty or bad probe: [`go/cmd/nas-v2/readiness.go:143`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/readiness.go#L143)
- E2 — validated; deadline started: [`go/cmd/nas-v2/readiness.go:158`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/readiness.go#L158)
- E3 — all probes pass and context still valid: [`go/cmd/nas-v2/readiness.go:166`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/readiness.go#L166)
- E4 — any probe fails: [`go/cmd/nas-v2/readiness.go:162`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/readiness.go#L162)
- E5 — interval elapsed before deadline: [`go/cmd/nas-v2/readiness.go:169`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/readiness.go#L169)
- E6 — deadline or parent cancellation: [`go/cmd/nas-v2/readiness.go:174`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/readiness.go#L174)
- E7 — deadline or parent cancellation: [`go/cmd/nas-v2/readiness.go:171`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/readiness.go#L171)

## V2-16 Managed service runtime display

**DERIVED (not FSM) — computed native status classifier**

- **State owner:** `controlStateLabel`
- **Representation:** aggregated systemd states, unavailable/running, mode, workload kind
- **Semantics:** Labels are computed with ordered precedence. Not stored states, not legal transition edges, and do not prove readiness. In particular Scheduled/Sleeping reflect policy and observed unit state, not a unique systemd ActiveState.

```mermaid
flowchart TD
    start((START))
    n0["Observe unit snapshot"]
    n1["Status unavailable"]
    n2["Failed"]
    n3["Starting"]
    n4["Stopping"]
    n5["Reloading"]
    n6["Running"]
    n7["Scheduled"]
    n8["Sleeping"]
    n9["Stopped"]
    start --> n0
    n0 -->|"E1: unknown, no states or unsupported states"| n1
    n0 -->|"E2: any failed"| n2
    n0 -->|"E3: any activating"| n3
    n0 -->|"E4: any deactivating"| n4
    n0 -->|"E5: any reloading"| n5
    n0 -->|"E6: running aggregate"| n6
    n0 -->|"E7: job and active member"| n7
    n0 -->|"E8: on-demand not running"| n8
    n0 -->|"E9: fallback"| n9
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0 inferred
    classDef derived fill:#fef3c7,stroke:#d97706,color:#451a03
    class n1,n2,n3,n4,n5,n6,n7,n8,n9 derived
```

**Transition evidence**

- E1 — unknown, no states or unsupported states: [`go/cmd/nas-v2/control.go:95`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L95)
- E2 — any failed: [`go/cmd/nas-v2/control.go:97`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L97)
- E3 — any activating: [`go/cmd/nas-v2/control.go:99`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L99)
- E4 — any deactivating: [`go/cmd/nas-v2/control.go:101`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L101)
- E5 — any reloading: [`go/cmd/nas-v2/control.go:103`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L103)
- E6 — running aggregate: [`go/cmd/nas-v2/control.go:107`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L107)
- E7 — job and active member: [`go/cmd/nas-v2/control.go:109`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L109)
- E8 — on-demand not running: [`go/cmd/nas-v2/control.go:111`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L111)
- E9 — fallback: [`go/cmd/nas-v2/control.go:113`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/control.go#L113)

## ID-01 Account plan apply and cancellation

**IMPLICIT — journaled non-atomic reconciliation**

- **State owner:** `identity.ApplyAccountPlan / runAccountPlan`
- **Representation:** opjournal records, plan fingerprint, users/roles and administrator set
- **Semantics:** Uses SET-02/SET-03. Completed mutations are verified when resuming; password changes are repeated after confirmation. Existing admin removals come last and at least one enabled admin must remain. Cancellation archives definite failure; no reversal of completed mutations. No account-specific acknowledgement command was found: the shared helper is called by first-run recovery only. Manual account recovery blocks normal resume; do not invent an automatic reset path.

```mermaid
flowchart TD
    start((START))
    n0["Reviewed account plan"]
    n1["Journal opened"]
    n2["Ensure reserved groups"]
    n3["Validate live accounts"]
    n4["Reject / failed"]
    n5["Apply accounts"]
    n6["Password write"]
    n7["Deactivate missing managed users"]
    n8["Verify final admins"]
    n9["complete"]
    n10["failed"]
    n11["manual-recovery-required"]
    n12["cancelled"]
    start --> n0
    n0 -->|"E1: validate resume fingerprint and password reapply consent"| n1
    n1 -->|"E2: reserved-groups step"| n2
    n2 -->|"E3: completed step revalidation and final admin set"| n3
    n3 -->|"E4: no final admin or readback drift"| n4
    n3 -->|"E5: sort active admins first, former admins last"| n5
    n5 -->|"E6: create/update next user or verify prior step"| n5
    n5 -->|"E7: if requested, separate password step"| n6
    n6 -->|"E8: write succeeded; mark complete"| n5
    n5 -->|"E9: optional; not reserved"| n7
    n7 -->|"E10: read current provider state"| n8
    n5 -->|"E11: no missing-user deactivation"| n8
    n8 -->|"E12: exact intended enabled admin set; complete journal"| n9
    n5 -->|"E13: definite failure"| n10
    n6 -->|"E14: ambiguous mutation"| n11
    n7 -->|"E15: ambiguous mutation"| n11
    n8 -->|"E16: final readback mismatch"| n10
    n10 -->|"E17: retry same plan; reconfirm passwords if required"| n1
    n10 -->|"E18: exact reviewed fingerprint and revision; archive first"| n12
    n11 -->|"E19: Open refuses; cancellation rejects uncertain step"| n11
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10,n11,n12 inferred
```

**Transition evidence**

- E1 — validate resume fingerprint and password reapply consent: [`go/internal/identity/accounts.go:241`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L241)
- E2 — reserved-groups step: [`go/internal/identity/accounts.go:361`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L361)
- E3 — completed step revalidation and final admin set: [`go/internal/identity/accounts.go:393`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L393)
- E4 — no final admin or readback drift: [`go/internal/identity/accounts.go:439`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L439)
- E5 — sort active admins first, former admins last: [`go/internal/identity/accounts.go:456`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L456)
- E6 — create/update next user or verify prior step: [`go/internal/identity/accounts.go:473`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L473)
- E7 — if requested, separate password step: [`go/internal/identity/accounts.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L491)
- E8 — write succeeded; mark complete: [`go/internal/identity/accounts.go:500`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L500)
- E9 — optional; not reserved: [`go/internal/identity/accounts.go:398`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L398)
- E10 — read current provider state: [`go/internal/identity/accounts.go:523`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L523)
- E11 — no missing-user deactivation: [`go/internal/identity/accounts.go:523`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L523)
- E12 — exact intended enabled admin set; complete journal: [`go/internal/identity/accounts.go:542`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L542)
- E13 — definite failure: [`go/internal/identity/accounts.go:80`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L80)
- E14 — ambiguous mutation: [`go/internal/identity/accounts.go:495`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L495)
- E15 — ambiguous mutation: [`go/internal/identity/accounts.go:253`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L253)
- E16 — final readback mismatch: [`go/internal/identity/accounts.go:532`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L532)
- E17 — retry same plan; reconfirm passwords if required: [`go/internal/identity/accounts.go:235`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L235)
- E18 — exact reviewed fingerprint and revision; archive first: [`go/internal/identity/accounts.go:191`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L191)
- E19 — Open refuses; cancellation rejects uncertain step: [`go/internal/opjournal/opjournal.go:136`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L136), [`go/internal/identity/accounts.go:154`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/accounts.go#L154)

## ID-02 Syncthing ownership reconciliation

**EXPLICIT — persisted explicit phase machine**

- **State owner:** `identity.SyncthingReconciler`
- **Representation:** reconcileJournal.Phase; previous/desired ownership, generation, retained devices
- **Semantics:** A journal records prepared before mutation, mutated before verification and optional restart, committed before ownership file. Recovery accepts only exact ownership/generation matches. Partial upstream mutation is not undone. A committed journal can repair stale state file.

```mermaid
flowchart TD
    start((START))
    n0["No journal (conceptual)"]
    n1["prepared"]
    n2["mutated"]
    n3["committed"]
    n4["Recovery inspection (conceptual)"]
    n5["Ownership repaired (conceptual)"]
    n6["Refused (conceptual)"]
    start --> n0
    n0 -->|"E1: conflicts checked; persist journal"| n1
    n1 -->|"E2: delete/update managed folders/devices, retain refused deletion on conflict"| n1
    n1 -->|"E3: all writes finished; persist phase"| n2
    n2 -->|"E4: verify, optional restart, persist committed"| n3
    n3 -->|"E5: write ownership state, then remove journal"| n0
    n1 -->|"E6: interrupted previous journal"| n4
    n2 -->|"E7: interrupted after mutation"| n4
    n3 -->|"E8: crash before state write or journal cleanup"| n4
    n4 -->|"E9: committed journal authoritative; write expected ownership"| n5
    n4 -->|"E10: mutated + exact desired ownership already durable; remove journal"| n0
    n4 -->|"E11: generation or previous ownership mismatch"| n6
    n4 -->|"E12: previous ownership matches; new reconciliation can proceed"| n1
    n5 -->|"E13: new reconciliation after repair"| n1
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n4,n5,n6 inferred
```

**Transition evidence**

- E1 — conflicts checked; persist journal: [`go/internal/identity/syncthing.go:850`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L850)
- E2 — delete/update managed folders/devices, retain refused deletion on conflict: [`go/internal/identity/syncthing.go:874`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L874)
- E3 — all writes finished; persist phase: [`go/internal/identity/syncthing.go:941`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L941)
- E4 — verify, optional restart, persist committed: [`go/internal/identity/syncthing.go:962`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L962)
- E5 — write ownership state, then remove journal: [`go/internal/identity/syncthing.go:969`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L969)
- E6 — interrupted previous journal: [`go/internal/identity/syncthing.go:651`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L651)
- E7 — interrupted after mutation: [`go/internal/identity/syncthing.go:651`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L651)
- E8 — crash before state write or journal cleanup: [`go/internal/identity/syncthing.go:662`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L662)
- E9 — committed journal authoritative; write expected ownership: [`go/internal/identity/syncthing.go:667`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L667)
- E10 — mutated + exact desired ownership already durable; remove journal: [`go/internal/identity/syncthing.go:681`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L681)
- E11 — generation or previous ownership mismatch: [`go/internal/identity/syncthing.go:690`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L690)
- E12 — previous ownership matches; new reconciliation can proceed: [`go/internal/identity/syncthing.go:850`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L850)
- E13 — new reconciliation after repair: [`go/internal/identity/syncthing.go:850`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/syncthing.go#L850)

## ID-03 Identity HTTP calls

**IMPLICIT — read-retry / mutation ambiguity protocol**

- **State owner:** `identity.httpDoer.JSON`
- **Representation:** readOnly, attempts, transport / HTTP classification, result
- **Semantics:** Only reads can resend; mutation outcomes may be ambiguous and must not be automatically replayed. A failed dial is treated as unreachable; invalid JSON with mutation is ambiguous.

```mermaid
flowchart TD
    start((START))
    n0["Send request"]
    n1["Accepted"]
    n2["Retry wait"]
    n3["Definite error"]
    n4["Ambiguous error"]
    start --> n0
    n0 -->|"E1: successful HTTP and valid/empty JSON"| n1
    n0 -->|"E2: read-only transport failure, attempts remaining"| n2
    n0 -->|"E3: transient HTTP, read allowed"| n2
    n2 -->|"E4: retry delay then continue"| n0
    n0 -->|"E5: unreachable or read failure"| n3
    n0 -->|"E6: definite HTTP rejection"| n3
    n0 -->|"E7: mutation transport failure not definitely unreachable"| n4
    n0 -->|"E8: uncertain HTTP"| n4
    n0 -->|"E9: mutation invalid JSON"| n4
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4 inferred
```

**Transition evidence**

- E1 — successful HTTP and valid/empty JSON: [`go/internal/identity/httpjson.go:207`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L207)
- E2 — read-only transport failure, attempts remaining: [`go/internal/identity/httpjson.go:194`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L194)
- E3 — transient HTTP, read allowed: [`go/internal/identity/httpjson.go:219`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L219)
- E4 — retry delay then continue: [`go/internal/identity/httpjson.go:220`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L220)
- E5 — unreachable or read failure: [`go/internal/identity/httpjson.go:197`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L197)
- E6 — definite HTTP rejection: [`go/internal/identity/httpjson.go:227`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L227)
- E7 — mutation transport failure not definitely unreachable: [`go/internal/identity/httpjson.go:203`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L203)
- E8 — uncertain HTTP: [`go/internal/identity/httpjson.go:223`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L223)
- E9 — mutation invalid JSON: [`go/internal/identity/httpjson.go:213`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/httpjson.go#L213)

## ID-04 Identity mutation approval

**IMPLICIT — single-use authorization object**

- **State owner:** `identityplan.Read / Approval.Take`
- **Representation:** Approval.target, used flag, expected Kind; fresh source read
- **Semantics:** A one-shot capability, not an account state. Failed Take with wrong kind does not consume; successful take sets used. Kind/Refusal are discriminants and decisions, not lifecycle states.

```mermaid
flowchart TD
    start((START))
    n0["No approval"]
    n1["Granted"]
    n2["Consumed"]
    start --> n0
    n0 -->|"E1: read-specific approved target"| n1
    n1 -->|"E2: Take matching kind, mark used"| n2
    n1 -->|"E3: wrong kind/NoKind fails, not consumed"| n1
    n2 -->|"E4: repeated Take rejects"| n2
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2 inferred
```

**Transition evidence**

- E1 — read-specific approved target: [`go/internal/identityplan/approval.go:157`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan/approval.go#L157)
- E2 — Take matching kind, mark used: [`go/internal/identityplan/approval.go:144`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan/approval.go#L144)
- E3 — wrong kind/NoKind fails, not consumed: [`go/internal/identityplan/approval.go:141`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan/approval.go#L141)
- E4 — repeated Take rejects: [`go/internal/identityplan/approval.go:141`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan/approval.go#L141)

## DATA-01 Mutable state restore

**EXPLICIT — persistent named transaction journal**

- **State owner:** `nasstate.Manager.restoreBundle`
- **Representation:** journalRecord.Status; restore ID; rollback bundle, snapshot, stateMutated
- **Semantics:** Statuses are string-valued persisted phases, not type enforced. Failures before successful quiesce restore units only; after stateMutated apply rollback bundle and restore consumers. Unknown/interrupted status blocks new restore until explicit restore-ID/host recovery acknowledgement.

```mermaid
flowchart TD
    start((START))
    n0["No unresolved restore (conceptual)"]
    n1["preparing"]
    n2["failed"]
    n3["skipped-unchanged"]
    n4["capturing-rollback"]
    n5["rollback-captured"]
    n6["quiescing"]
    n7["quiesced"]
    n8["state-applied"]
    n9["committed"]
    n10["Recover units (conceptual)"]
    n11["rolling-back"]
    n12["failed-before-apply"]
    n13["manual-recovery-required"]
    n14["failed-rolled-back"]
    n15["recovery-acknowledged"]
    n16["Unknown / interrupted (conceptual)"]
    start --> n0
    n0 -->|"E1: root, resolved restore, capacity; create journal"| n1
    n1 -->|"E2: prepare error"| n2
    n1 -->|"E3: advisory drift check confirms no drift; journal write succeeds"| n3
    n1 -->|"E4: capturing pre-mutation bundle"| n4
    n4 -->|"E5: export succeeds"| n5
    n5 -->|"E6: preflight absence safe; stop consumers"| n6
    n6 -->|"E7: unit stop succeeded; journal snapshot"| n7
    n7 -->|"E8: stateMutated flag; apply extracted authorities"| n8
    n8 -->|"E9: verify before reapply consumers and persist"| n9
    n4 -->|"E10: failure before stateMutated"| n10
    n5 -->|"E11: preflight error"| n10
    n6 -->|"E12: unit stop failure"| n10
    n7 -->|"E13: apply failure after stateMutated becomes true"| n11
    n8 -->|"E14: verify/reapply or commit failure"| n11
    n10 -->|"E15: unit recovery succeeded"| n12
    n10 -->|"E16: unit recovery failed"| n13
    n11 -->|"E17: rollback succeeded"| n14
    n11 -->|"E18: rollback failed"| n13
    n13 -->|"E19: archive prior record, validate restore ID/host"| n15
    n16 -->|"E20: operator recovery + matching unresolved ID/host"| n15
    n2 -->|"E21: terminal status permits future new restore, not resume"| n0
    n3 -->|"E22: terminal status permits future new restore, not resume"| n0
    n9 -->|"E23: terminal status permits future new restore, not resume"| n0
    n12 -->|"E24: terminal status permits future new restore, not resume"| n0
    n14 -->|"E25: terminal status permits future new restore, not resume"| n0
    n15 -->|"E26: terminal status permits future new restore, not resume"| n0
    n7 -->|"E27: quiesced journal write itself fails before stateMutated set"| n10
    n1 -->|"E28: process death leaves unfinished journal; any nonterminal phase may be interrupted"| n16
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n1,n2,n3,n4,n5,n6,n7,n8,n9,n11,n12,n13,n14,n15 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n10,n16 inferred
```

**Transition evidence**

- E1 — root, resolved restore, capacity; create journal: [`go/internal/nasstate/restore_flow.go:115`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L115)
- E2 — prepare error: [`go/internal/nasstate/restore_flow.go:251`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L251)
- E3 — advisory drift check confirms no drift; journal write succeeds: [`go/internal/nasstate/restore_flow.go:183`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L183)
- E4 — capturing pre-mutation bundle: [`go/internal/nasstate/restore_flow.go:190`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L190)
- E5 — export succeeds: [`go/internal/nasstate/restore_flow.go:199`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L199)
- E6 — preflight absence safe; stop consumers: [`go/internal/nasstate/restore_flow.go:207`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L207)
- E7 — unit stop succeeded; journal snapshot: [`go/internal/nasstate/restore_flow.go:213`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L213)
- E8 — stateMutated flag; apply extracted authorities: [`go/internal/nasstate/restore_flow.go:226`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L226)
- E9 — verify before reapply consumers and persist: [`go/internal/nasstate/restore_flow.go:238`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L238)
- E10 — failure before stateMutated: [`go/internal/nasstate/restore_flow.go:261`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L261)
- E11 — preflight error: [`go/internal/nasstate/restore_flow.go:261`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L261)
- E12 — unit stop failure: [`go/internal/nasstate/restore_flow.go:261`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L261)
- E13 — apply failure after stateMutated becomes true: [`go/internal/nasstate/restore_flow.go:277`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L277)
- E14 — verify/reapply or commit failure: [`go/internal/nasstate/restore_flow.go:277`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L277)
- E15 — unit recovery succeeded: [`go/internal/nasstate/restore_flow.go:272`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L272)
- E16 — unit recovery failed: [`go/internal/nasstate/restore_flow.go:264`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L264)
- E17 — rollback succeeded: [`go/internal/nasstate/restore_flow.go:289`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L289)
- E18 — rollback failed: [`go/internal/nasstate/restore_flow.go:264`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L264)
- E19 — archive prior record, validate restore ID/host: [`go/internal/nasstate/restore.go:555`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L555)
- E20 — operator recovery + matching unresolved ID/host: [`go/internal/nasstate/restore.go:555`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L555)
- E21 — terminal status permits future new restore, not resume: [`go/internal/nasstate/restore.go:482`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L482)
- E22 — terminal status permits future new restore, not resume: [`go/internal/nasstate/restore.go:482`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L482)
- E23 — terminal status permits future new restore, not resume: [`go/internal/nasstate/restore.go:482`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L482)
- E24 — terminal status permits future new restore, not resume: [`go/internal/nasstate/restore.go:482`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L482)
- E25 — terminal status permits future new restore, not resume: [`go/internal/nasstate/restore.go:482`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L482)
- E26 — terminal status permits future new restore, not resume: [`go/internal/nasstate/restore.go:482`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L482)
- E27 — quiesced journal write itself fails before stateMutated set: [`go/internal/nasstate/restore_flow.go:213`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L213), [`go/internal/nasstate/restore_flow.go:261`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore_flow.go#L261)
- E28 — process death leaves unfinished journal; any nonterminal phase may be interrupted: [`go/internal/nasstate/restore.go:482`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/restore.go#L482)

## DATA-02 Mutable state bundle export

**IMPLICIT — quiesce / publish / restore consumers**

- **State owner:** `nasstate.Manager.exportBundle`
- **Representation:** unitSnapshot, temporary staging, signed manifest, output path
- **Semantics:** Quiesce optional. Deferred unit restore is installed after successful stop; failure during stop returns before that defer. Publication and consumer recovery are separate outcomes; exported bundle may exist despite restore error. Manifest entry Status enum describes capture result rather than transaction lifecycle.

```mermaid
flowchart TD
    start((START))
    n0["Export request"]
    n1["Quiesce selected units"]
    n2["Capture authorities"]
    n3["Failed before deferred recovery"]
    n4["Signed staged manifest"]
    n5["Bundle published"]
    n6["Restore prior units"]
    n7["Returned outcome"]
    n8["Recovery failed"]
    start --> n0
    n0 -->|"E1: shouldQuiesceExport or override"| n1
    n0 -->|"E2: quiesce false"| n2
    n1 -->|"E3: successful stop; prepare database as needed"| n2
    n1 -->|"E4: stopUnits fails before defer"| n3
    n2 -->|"E5: capture entries, write manifest + staging limit"| n4
    n4 -->|"E6: publish bundle"| n5
    n5 -->|"E7: deferred unit restore if snapshot nonempty"| n6
    n2 -->|"E8: error after defer registered; restore if snapshot"| n6
    n4 -->|"E9: publication error after defer"| n6
    n6 -->|"E10: recover success preserves original result"| n7
    n6 -->|"E11: join prior error or return recovery error"| n8
    n5 -->|"E12: empty unit snapshot skips recovery"| n7
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8 inferred
```

**Transition evidence**

- E1 — shouldQuiesceExport or override: [`go/internal/nasstate/export.go:31`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L31)
- E2 — quiesce false: [`go/internal/nasstate/export.go:71`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L71)
- E3 — successful stop; prepare database as needed: [`go/internal/nasstate/export.go:56`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L56)
- E4 — stopUnits fails before defer: [`go/internal/nasstate/export.go:38`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L38)
- E5 — capture entries, write manifest + staging limit: [`go/internal/nasstate/export.go:100`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L100)
- E6 — publish bundle: [`go/internal/nasstate/export.go:106`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L106)
- E7 — deferred unit restore if snapshot nonempty: [`go/internal/nasstate/export.go:46`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L46)
- E8 — error after defer registered; restore if snapshot: [`go/internal/nasstate/export.go:46`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L46)
- E9 — publication error after defer: [`go/internal/nasstate/export.go:46`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L46)
- E10 — recover success preserves original result: [`go/internal/nasstate/export.go:48`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L48)
- E11 — join prior error or return recovery error: [`go/internal/nasstate/export.go:50`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L50)
- E12 — empty unit snapshot skips recovery: [`go/internal/nasstate/export.go:43`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/export.go#L43)

## DATA-03 Backup staging and cleanup

**IMPLICIT — durable resource-obligation controller**

- **State owner:** `nas-v2 backupRuntime`
- **Representation:** backupRuntimeState.Snapshots and NativeDumps, paths marker, native resources
- **Semantics:** Obligations persist before native snapshot/dump side effects. New prepare refuses old obligations. Cleanup removes in reverse and persists each successful removal; failure leaves obligations for retry. Restic reads exact paths created by prepare.

```mermaid
flowchart TD
    start((START))
    n0["No outstanding obligations"]
    n1["Preparing"]
    n2["Obligation persisted"]
    n3["Native artifact prepared"]
    n4["Ready for backup"]
    n5["Cleaning"]
    n6["Cleanup outstanding"]
    start --> n0
    n0 -->|"E1: inventory loaded and prior obligations empty"| n1
    n1 -->|"E2: append snapshot before mutation"| n2
    n2 -->|"E3: native snapshot after persist"| n3
    n3 -->|"E4: next resource"| n1
    n1 -->|"E5: prepareResources succeeds, paths published"| n4
    n4 -->|"E6: backup cleanup invoked"| n5
    n1 -->|"E7: prepare failure; cleanup without cancellation"| n5
    n5 -->|"E8: remove resource and persist shortened list"| n5
    n5 -->|"E9: any removal/persist failure"| n6
    n5 -->|"E10: remove durable state and paths after success"| n0
    n6 -->|"E11: operator/systemd retries cleanup"| n5
    n6 -->|"E12: new prepare refused until cleanup"| n6
    n1 -->|"E13: append dump mapping before invoking prep unit"| n2
    n2 -->|"E14: restart native prep unit, verify nonempty regular artifact directory"| n3
    n5 -->|"E15: remove each native dump then persist reduced obligations"| n5
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6 inferred
```

**Transition evidence**

- E1 — inventory loaded and prior obligations empty: [`go/cmd/nas-v2/backup_runtime.go:402`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L402)
- E2 — append snapshot before mutation: [`go/cmd/nas-v2/backup_runtime.go:332`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L332)
- E3 — native snapshot after persist: [`go/cmd/nas-v2/backup_runtime.go:336`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L336)
- E4 — next resource: [`go/cmd/nas-v2/backup_runtime.go:403`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L403)
- E5 — prepareResources succeeds, paths published: [`go/cmd/nas-v2/backup_runtime.go:381`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L381), [`go/cmd/nas-v2/backup_runtime.go:387`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L387)
- E6 — backup cleanup invoked: [`go/cmd/nas-v2/backup_runtime.go:294`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L294)
- E7 — prepare failure; cleanup without cancellation: [`go/cmd/nas-v2/backup_runtime.go:408`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L408)
- E8 — remove resource and persist shortened list: [`go/cmd/nas-v2/backup_runtime.go:275`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L275)
- E9 — any removal/persist failure: [`go/cmd/nas-v2/backup_runtime.go:303`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L303)
- E10 — remove durable state and paths after success: [`go/cmd/nas-v2/backup_runtime.go:305`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L305)
- E11 — operator/systemd retries cleanup: [`go/cmd/nas-v2/backup_runtime.go:294`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L294)
- E12 — new prepare refused until cleanup: [`go/cmd/nas-v2/backup_runtime.go:400`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L400)
- E13 — append dump mapping before invoking prep unit: [`go/cmd/nas-v2/backup_runtime.go:192`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L192), [`go/cmd/nas-v2/backup_runtime.go:193`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L193)
- E14 — restart native prep unit, verify nonempty regular artifact directory: [`go/cmd/nas-v2/backup_runtime.go:196`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L196), [`go/cmd/nas-v2/backup_runtime.go:210`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L210)
- E15 — remove each native dump then persist reduced obligations: [`go/cmd/nas-v2/backup_runtime.go:286`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_runtime.go#L286)

## DATA-04 Backup / restore verification run evidence

**IMPLICIT — durable attempt/result protocol**

- **State owner:** `nas-backup-status + systemd ExecStartPre/ExecStopPost`
- **Representation:** Attempt and Record files, RunID, repository fingerprint, SERVICE_RESULT
- **Semantics:** Same parameterized machine for backup and restore-verify. Recording failure is intentionally nonfatal to unit result; pending means attempt not matched to result, possibly interrupted rather than actually running. Repository changes invalidate prior evidence. Result filtered by repository change is an observation, not file removal.

```mermaid
flowchart TD
    start((START))
    n0["No current run evidence"]
    n1["Attempt recorded"]
    n2["Result recorded"]
    n3["Unrecorded outcome"]
    n4["Result recorded / attempt removed"]
    start --> n0
    n0 -->|"E1: ExecStartPre writes attempt"| n1
    n1 -->|"E2: ExecStopPost records SERVICE_RESULT and run identity"| n2
    n1 -->|"E3: attempt not matched to record"| n3
    n2 -->|"E4: remove attempt after result file persisted"| n4
    n4 -->|"E5: next invocation"| n1
    n3 -->|"E6: late record matching attempt"| n2
    n3 -->|"E7: next invocation (new run ID)"| n1
    n4 -->|"E8: repository fingerprint differs (result filtered, not deleted)"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4 inferred
```

**Transition evidence**

- E1 — ExecStartPre writes attempt: [`go/internal/backupstatus/record.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/record.go#L167)
- E2 — ExecStopPost records SERVICE_RESULT and run identity: [`go/internal/backupstatus/record.go:199`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/record.go#L199)
- E3 — attempt not matched to record: [`go/internal/backupstatus/status.go:99`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/status.go#L99)
- E4 — remove attempt after result file persisted: [`go/internal/backupstatus/record.go:232`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/record.go#L232)
- E5 — next invocation: [`go/internal/backupstatus/record.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/record.go#L167)
- E6 — late record matching attempt: [`go/internal/backupstatus/record.go:216`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/record.go#L216)
- E7 — next invocation (new run ID): [`go/internal/backupstatus/record.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/record.go#L167)
- E8 — repository fingerprint differs (result filtered, not deleted): [`go/internal/backupstatus/status.go:100`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/status.go#L100)

## DATA-05 Isolated backup restore verification

**IMPLICIT — bounded job workflow**

- **State owner:** `nas-backup-restore-verify service and nas-v2 backup-verify`
- **Representation:** scratch restore tree, native artifacts, status protocol DATA-04
- **Semantics:** Restores latest backup into isolated staging, then checks compiled inventory and host recovery substrate. Does not prove independent-host restore. EXIT cleanup removes staging; status recorded by systemd hook.

```mermaid
flowchart TD
    start((START))
    n0["Verification invoked"]
    n1["Allocate isolated restore root"]
    n2["Restoring latest"]
    n3["Verify inventory"]
    n4["Verify host recovery substrate"]
    n5["Cleanup / returned result"]
    start --> n0
    n0 -->|"E1: cleanup stale root and verify free space"| n1
    n1 -->|"E2: Restic restore into staging"| n2
    n2 -->|"E3: native format checks and resource presence"| n3
    n3 -->|"E4: host checks after generic verifier"| n4
    n4 -->|"E5: trap cleanup EXIT"| n5
    n1 -->|"E6: any setup error"| n5
    n2 -->|"E7: restore error"| n5
    n3 -->|"E8: verification error"| n5
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5 inferred
```

**Transition evidence**

- E1 — cleanup stale root and verify free space: [`modules/nas/config/storage-monitoring.nix:304`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L304)
- E2 — Restic restore into staging: [`modules/nas/config/storage-monitoring.nix:308`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L308)
- E3 — native format checks and resource presence: [`modules/nas/config/storage-monitoring.nix:314`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L314)
- E4 — host checks after generic verifier: [`go/cmd/nas-v2/backup_verify.go:310`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/backup_verify.go#L310)
- E5 — trap cleanup EXIT: [`modules/nas/config/storage-monitoring.nix:301`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L301)
- E6 — any setup error: [`modules/nas/config/storage-monitoring.nix:301`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L301)
- E7 — restore error: [`modules/nas/config/storage-monitoring.nix:301`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L301)
- E8 — verification error: [`modules/nas/config/storage-monitoring.nix:301`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/storage-monitoring.nix#L301)

## DATA-06 Archive extraction transaction

**IMPLICIT — resource acquisition / compensation**

- **State owner:** `stateio.Extraction`
- **Representation:** os.Root, created paths, deferred directory mode map
- **Semantics:** Commit applies directory modes newest first, closes root; Abort removes only recorded created paths and closes root. Abort ignores individual remove/close errors; no state enum and no durability/rollback proof implied.

```mermaid
flowchart TD
    start((START))
    n0["Extraction open"]
    n1["Extracting"]
    n2["Commit directory modes"]
    n3["Closed / committed"]
    n4["Abort cleanup"]
    n5["Closed / cleanup attempted"]
    start --> n0
    n0 -->|"E1: append created paths"| n1
    n1 -->|"E2: explicit Commit"| n2
    n2 -->|"E3: chmod succeeds and close called"| n3
    n2 -->|"E4: chmod failure"| n4
    n1 -->|"E5: caller aborts on failure"| n4
    n4 -->|"E6: reverse remove and close"| n5
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5 inferred
```

**Transition evidence**

- E1 — append created paths: [`go/internal/stateio/extract.go:101`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/extract.go#L101)
- E2 — explicit Commit: [`go/internal/stateio/extract.go:138`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/extract.go#L138)
- E3 — chmod succeeds and close called: [`go/internal/stateio/extract.go:155`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/extract.go#L155)
- E4 — chmod failure: [`go/internal/stateio/extract.go:152`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/extract.go#L152)
- E5 — caller aborts on failure: [`go/internal/stateio/extract.go:162`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/extract.go#L162)
- E6 — reverse remove and close: [`go/internal/stateio/extract.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/extract.go#L167)

## OPS-03 NixOS update activation

**IMPLICIT — compensating shell deployment transaction**

- **State owner:** `scripts/update-nas.sh`
- **Representation:** rollback_needed, runtime_activation_attempted, source_promoted, profile link, export snapshot, manual marker
- **Semantics:** Build-only and sync-only paths exist. Test activation is before persistent switch; both run health and independent management probes. Trap only rolls back phases entered; incomplete rollback writes manual recovery marker and exit 70. Mutable state restore is DATA-01, not system generation rollback.

```mermaid
flowchart TD
    start((START))
    n0["Candidate under review"]
    n1["Preflight / evaluate"]
    n2["Built (not activated)"]
    n3["Finished build-only"]
    n4["Source promoted (sync-only)"]
    n5["Snapshot captured"]
    n6["Temporary activation"]
    n7["Temporarily healthy"]
    n8["Persistent switch"]
    n9["Persistent healthy"]
    n10["Source promoted"]
    n11["Committed"]
    n12["Rollback"]
    n13["Failed / restored"]
    n14["Manual recovery required"]
    start --> n0
    n0 -->|"E1: independent probe validated, baseline health, flake checks"| n1
    n1 -->|"E2: nixos-rebuild build"| n2
    n2 -->|"E3: without apply or sync"| n3
    n2 -->|"E4: sync without apply"| n4
    n2 -->|"E5: apply: usable baseline and state export"| n5
    n5 -->|"E6: set rollback flags, nixos-rebuild test"| n6
    n6 -->|"E7: protected restart and health/probe"| n7
    n7 -->|"E8: nixos-rebuild switch"| n8
    n8 -->|"E9: verify profile advanced, health/probe again"| n9
    n9 -->|"E10: optional sync fast-forward"| n10
    n9 -->|"E11: no promotion needed; clear marker and rollback flags"| n11
    n10 -->|"E12: clear marker and rollback flags"| n11
    n6 -->|"E13: error after flags set"| n12
    n7 -->|"E14: error before switch"| n12
    n8 -->|"E15: failure after test activation"| n12
    n9 -->|"E16: promotion or later failure before commit"| n12
    n10 -->|"E17: failure before rollback flag cleared"| n12
    n12 -->|"E18: conditional profile, runtime, mutable state, source rollback"| n13
    n12 -->|"E19: rollback_errors nonempty; marker, exit 70"| n14
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10,n11,n12,n13,n14 inferred
```

**Transition evidence**

- E1 — independent probe validated, baseline health, flake checks: [`scripts/update-nas.sh:385`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L385)
- E2 — nixos-rebuild build: [`scripts/update-nas.sh:632`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L632)
- E3 — without apply or sync: [`scripts/update-nas.sh:671`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L671)
- E4 — sync without apply: [`scripts/update-nas.sh:671`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L671)
- E5 — apply: usable baseline and state export: [`scripts/update-nas.sh:522`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L522)
- E6 — set rollback flags, nixos-rebuild test: [`scripts/update-nas.sh:649`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L649)
- E7 — protected restart and health/probe: [`scripts/update-nas.sh:651`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L651)
- E8 — nixos-rebuild switch: [`scripts/update-nas.sh:657`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L657)
- E9 — verify profile advanced, health/probe again: [`scripts/update-nas.sh:659`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L659)
- E10 — optional sync fast-forward: [`scripts/update-nas.sh:666`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L666)
- E11 — no promotion needed; clear marker and rollback flags: [`scripts/update-nas.sh:563`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L563)
- E12 — clear marker and rollback flags: [`scripts/update-nas.sh:563`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L563)
- E13 — error after flags set: [`scripts/update-nas.sh:568`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L568)
- E14 — error before switch: [`scripts/update-nas.sh:568`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L568)
- E15 — failure after test activation: [`scripts/update-nas.sh:568`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L568)
- E16 — promotion or later failure before commit: [`scripts/update-nas.sh:568`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L568)
- E17 — failure before rollback flag cleared: [`scripts/update-nas.sh:568`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L568)
- E18 — conditional profile, runtime, mutable state, source rollback: [`scripts/update-nas.sh:583`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L583)
- E19 — rollback_errors nonempty; marker, exit 70: [`scripts/update-nas.sh:595`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L595)

## RES-01 Secret memory holder lifetime

**IMPLICIT — shared resource lifecycle**

- **State owner:** `secret.Secret / box`
- **Representation:** shared box data and destroyed flag; aliases share backing data
- **Semantics:** FromBytes copies into box. Destroy overwrites and clears bytes, marks destroyed; aliases observe empty. Repeated Destroy no-op. Formatting and marshal are redaction/refusal, not state changes. No claim all external copies are wiped.

```mermaid
flowchart TD
    start((START))
    n0["Allocated"]
    n1["Destroyed"]
    start --> n0
    n0 -->|"E1: read via bytes / holder use"| n0
    n0 -->|"E2: zero backing buffer and set destroyed"| n1
    n1 -->|"E3: access returns nil / destroy idempotent"| n1
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1 inferred
```

**Transition evidence**

- E1 — read via bytes / holder use: [`go/internal/secret/secret.go:131`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/secret/secret.go#L131)
- E2 — zero backing buffer and set destroyed: [`go/internal/secret/secret.go:179`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/secret/secret.go#L179)
- E3 — access returns nil / destroy idempotent: [`go/internal/secret/secret.go:133`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/secret/secret.go#L133)

## RES-02 KeePass session credential lifetime

**IMPLICIT — resource lifecycle**

- **State owner:** `keepass.Database.Unlock / Session.Close`
- **Representation:** Session contains password Secret; Close destroys holder
- **Semantics:** Session is not a persistent KeePass daemon or cached database unlock. Per command uses password on stdin; Close destroys it.

```mermaid
flowchart TD
    start((START))
    n0["Locked / no session"]
    n1["Session credential available"]
    n2["Refused"]
    n3["Credential destroyed"]
    start --> n0
    n0 -->|"E1: unlock probe succeeds"| n1
    n0 -->|"E2: unlock probe fails"| n2
    n1 -->|"E3: per-command KeePass access"| n1
    n1 -->|"E4: Close calls Destroy"| n3
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3 inferred
```

**Transition evidence**

- E1 — unlock probe succeeds: [`go/internal/keepass/keepass.go:245`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/keepass/keepass.go#L245)
- E2 — unlock probe fails: [`go/internal/keepass/keepass.go:245`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/keepass/keepass.go#L245)
- E3 — per-command KeePass access: [`go/internal/keepass/keepass.go:351`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/keepass/keepass.go#L351)
- E4 — Close calls Destroy: [`go/internal/keepass/keepass.go:306`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/keepass/keepass.go#L306)

## UI-01 Setup plan and review refresh

**IMPLICIT — client async lifecycle**

- **State owner:** `first-run wizard App`
- **Representation:** plan, planError, planRequest, planSettled, allowDestructive
- **Semantics:** Plan generation counter and settled counter coordinate refresh/recheck. Changing plan resets destructive consent. Navigation is library wizard state, not backend workflow.

```mermaid
flowchart TD
    start((START))
    n0["Plan not loaded"]
    n1["Loading/rechecking"]
    n2["Plan returned"]
    n3["Plan error"]
    start --> n0
    n0 -->|"E1: effect clears previous plan/error"| n1
    n1 -->|"E2: fetch resolved; increment settled"| n2
    n1 -->|"E3: fetch fails; increment settled"| n3
    n2 -->|"E4: operator refresh; reset destructive consent"| n1
    n3 -->|"E5: retry request"| n1
    n2 -->|"E6: storage form provides updated plan; clear consent"| n2
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3 inferred
```

**Transition evidence**

- E1 — effect clears previous plan/error: [`setup/first-run-wizard/src/index.jsx:72`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L72)
- E2 — fetch resolved; increment settled: [`setup/first-run-wizard/src/index.jsx:77`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L77)
- E3 — fetch fails; increment settled: [`setup/first-run-wizard/src/index.jsx:82`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L82)
- E4 — operator refresh; reset destructive consent: [`setup/first-run-wizard/src/index.jsx:66`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L66)
- E5 — retry request: [`setup/first-run-wizard/src/index.jsx:67`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L67)
- E6 — storage form provides updated plan; clear consent: [`setup/first-run-wizard/src/index.jsx:66`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L66)

## UI-02 First-start job submission / polling / reboot

**IMPLICIT — client async lifecycle**

- **State owner:** `ConfirmStep.jsx`
- **Representation:** job, capability, busy, resuming, resumeAttempted, pollingInterrupted, pendingRecheck, recoveryCleared, rebooting/rebootRequested
- **Semantics:** Client lifecycle is parallel to SET-04, not authority. Polling interruption does not imply worker failure; refresh resumes instead of resubmitting. Failed-job recovery snapshot is cleared only by newly fetched ready plan. Reboot requires capability and completed job/plan authorization.

```mermaid
flowchart TD
    start((START))
    n0["No job displayed"]
    n1["Resuming"]
    n2["Job observed"]
    n3["Submitting"]
    n4["Polling"]
    n5["Polling interrupted"]
    n6["Terminal observed"]
    n7["Recovery recheck pending"]
    n8["Retry allowed"]
    n9["Rebooting"]
    n10["Reboot requested"]
    start --> n0
    n0 -->|"E1: effect tries resume"| n1
    n1 -->|"E2: 404 clears job/token"| n0
    n1 -->|"E3: authorized resume returns job + capability"| n2
    n0 -->|"E4: valid form and explicit submit"| n3
    n3 -->|"E5: submit returns job + capability"| n2
    n3 -->|"E6: submit error; busy cleared"| n0
    n2 -->|"E7: has capability + jobId + nonterminal"| n4
    n4 -->|"E8: successful poll matching job ID"| n4
    n4 -->|"E9: request error, backoff"| n5
    n5 -->|"E10: retry poll succeeds"| n4
    n4 -->|"E11: backend returns terminal job; poll effect stops"| n6
    n6 -->|"E12: operator checks recovery with new plan request"| n7
    n7 -->|"E13: plan settled, still blocked or error"| n6
    n7 -->|"E14: newly settled plan ready"| n8
    n6 -->|"E15: ordinary failed job no recovery blocker"| n8
    n8 -->|"E16: explicit retry; validate inputs again"| n3
    n6 -->|"E17: completion + capability, POST reboot"| n9
    n9 -->|"E18: reboot accepted"| n10
    n9 -->|"E19: reboot error; clears rebooting"| n6
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10 inferred
```

**Transition evidence**

- E1 — effect tries resume: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:113`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L113)
- E2 — 404 clears job/token: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:126`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L126)
- E3 — authorized resume returns job + capability: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:122`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L122)
- E4 — valid form and explicit submit: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:212`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L212)
- E5 — submit returns job + capability: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:234`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L234)
- E6 — submit error; busy cleared: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:129`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L129)
- E7 — has capability + jobId + nonterminal: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:164`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L164)
- E8 — successful poll matching job ID: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:182`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L182)
- E9 — request error, backoff: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:187`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L187)
- E10 — retry poll succeeds: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:183`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L183)
- E11 — backend returns terminal job; poll effect stops: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:164`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L164)
- E12 — operator checks recovery with new plan request: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:151`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L151)
- E13 — plan settled, still blocked or error: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:141`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L141)
- E14 — newly settled plan ready: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:140`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L140)
- E15 — ordinary failed job no recovery blocker: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:102`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L102)
- E16 — explicit retry; validate inputs again: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:212`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L212)
- E17 — completion + capability, POST reboot: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:248`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L248)
- E18 — reboot accepted: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:256`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L256)
- E19 — reboot error; clears rebooting: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:260`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L260)

## UI-03 Browser unlock display

**IMPLICIT — client request lifecycle**

- **State owner:** `web/unlock/unlock.js`
- **Representation:** form visibility, button disabled, text/status kind and timers
- **Semantics:** Network disconnect can be due to successful Caddy reload; client reloads to observe actual state. No guarantee ready services from UI success.

```mermaid
flowchart TD
    start((START))
    n0["Locked form"]
    n1["Unlocked notice"]
    n2["Unlocking"]
    n3["Checking appliance"]
    n4["Portal navigation"]
    start --> n0
    n0 -->|"E1: status already unlocked"| n1
    n0 -->|"E2: nonempty password submit; disable button"| n2
    n0 -->|"E3: status busy or retry-after notice"| n0
    n2 -->|"E4: response confirms unlocked"| n1
    n2 -->|"E5: expired sign-in or API error; enable button"| n0
    n2 -->|"E6: connection drops; reload after delay"| n3
    n3 -->|"E7: reload; fresh status"| n0
    n3 -->|"E8: refresh finds unlocked"| n1
    n1 -->|"E9: hide form, redirect after 5 sec"| n4
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4 inferred
```

**Transition evidence**

- E1 — status already unlocked: [`web/unlock/unlock.js:36`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L36)
- E2 — nonempty password submit; disable button: [`web/unlock/unlock.js:53`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L53)
- E3 — status busy or retry-after notice: [`web/unlock/unlock.js:38`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L38)
- E4 — response confirms unlocked: [`web/unlock/unlock.js:67`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L67)
- E5 — expired sign-in or API error; enable button: [`web/unlock/unlock.js:79`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L79)
- E6 — connection drops; reload after delay: [`web/unlock/unlock.js:76`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L76)
- E7 — reload; fresh status: [`web/unlock/unlock.js:84`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L84)
- E8 — refresh finds unlocked: [`web/unlock/unlock.js:36`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L36)
- E9 — hide form, redirect after 5 sec: [`web/unlock/unlock.js:17`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L17)

## UI-04 Cockpit overview fetch

**IMPLICIT — client async lifecycle**

- **State owner:** `useOverview hook`
- **Representation:** loading, data, error
- **Semantics:** Retains old data on fetch failure; state flags not mutually exclusive. No enforced single-flight in this hook.

```mermaid
flowchart TD
    start((START))
    n0["Loading"]
    n1["Data available"]
    n2["Fetch error"]
    start --> n0
    n0 -->|"E1: fetch succeeds"| n1
    n0 -->|"E2: error recorded; prior data retained"| n2
    n2 -->|"E3: refresh again"| n0
    n1 -->|"E4: refresh again"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2 inferred
```

**Transition evidence**

- E1 — fetch succeeds: [`cockpit/src/hooks/use-overview.js:14`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-overview.js#L14)
- E2 — error recorded; prior data retained: [`cockpit/src/hooks/use-overview.js:17`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-overview.js#L17)
- E3 — refresh again: [`cockpit/src/hooks/use-overview.js:11`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-overview.js#L11)
- E4 — refresh again: [`cockpit/src/hooks/use-overview.js:11`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-overview.js#L11)

## UI-05 Cockpit mutation request

**IMPLICIT — client async lifecycle**

- **State owner:** `useMutation hook`
- **Representation:** busy/error/notice flags
- **Semantics:** Mutation promise completion, then refresh; refresh may fail independently. Busy flag cleared in finally. Not a lock or backend transition controller.

```mermaid
flowchart TD
    start((START))
    n0["Idle"]
    n1["Busy"]
    n2["Refreshing"]
    n3["Error"]
    start --> n0
    n0 -->|"E1: mutate starts; clear notice and error"| n1
    n1 -->|"E2: operation succeeded; set completed notice"| n2
    n1 -->|"E3: operation throws"| n3
    n2 -->|"E4: refresh returns; finally busy false"| n0
    n2 -->|"E5: refresh throws to mutation wrapper"| n3
    n3 -->|"E6: new mutation"| n1
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3 inferred
```

**Transition evidence**

- E1 — mutate starts; clear notice and error: [`cockpit/src/hooks/use-mutation.js:11`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-mutation.js#L11)
- E2 — operation succeeded; set completed notice: [`cockpit/src/hooks/use-mutation.js:17`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-mutation.js#L17)
- E3 — operation throws: [`cockpit/src/hooks/use-mutation.js:20`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-mutation.js#L20)
- E4 — refresh returns; finally busy false: [`cockpit/src/hooks/use-mutation.js:23`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-mutation.js#L23)
- E5 — refresh throws to mutation wrapper: [`cockpit/src/hooks/use-mutation.js:20`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-mutation.js#L20)
- E6 — new mutation: [`cockpit/src/hooks/use-mutation.js:11`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/hooks/use-mutation.js#L11)

## UI-06 Cockpit editor view mode

**EXPLICIT — explicit UI mode switch**

- **State owner:** `ServicesPage`
- **Representation:** editorMode string form/yaml
- **Semantics:** This is an explicit view-mode transition, not authority or saving state. Form and YAML views share document/revision; save request flags are modeled in UI-07.

```mermaid
flowchart TD
    start((START))
    n0["form"]
    n1["yaml"]
    start --> n0
    n0 -->|"E1: YAML editor chosen"| n1
    n1 -->|"E2: form editor chosen or document reload"| n0
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n0,n1 literal
```

**Transition evidence**

- E1 — YAML editor chosen: [`cockpit/src/pages/services-page.jsx:114`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L114)
- E2 — form editor chosen or document reload: [`cockpit/src/pages/services-page.jsx:41`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L41)

## UI-07 Cockpit editor load/save

**IMPLICIT — client optimistic edit workflow**

- **State owner:** `ServicesPage`
- **Representation:** document, formValue, yaml, editorError, saving; backend revision
- **Semantics:** Firmware/OS unaffected. Save delegates revision checking to V2-01. Error does not prove backend unchanged if failure happened after submission; reload fetches actual authority.

```mermaid
flowchart TD
    start((START))
    n0["No loaded document"]
    n1["Loaded / editing"]
    n2["Editor error"]
    n3["Saving"]
    start --> n0
    n0 -->|"E1: load document and form values"| n1
    n0 -->|"E2: load error"| n2
    n1 -->|"E3: save form or YAML"| n3
    n3 -->|"E4: save succeeds; clears error and refreshes"| n1
    n3 -->|"E5: save rejected or fails"| n2
    n2 -->|"E6: retry explicit save"| n3
    n2 -->|"E7: load current document"| n1
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3 inferred
```

**Transition evidence**

- E1 — load document and form values: [`cockpit/src/pages/services-page.jsx:37`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L37)
- E2 — load error: [`cockpit/src/pages/services-page.jsx:44`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L44)
- E3 — save form or YAML: [`cockpit/src/pages/services-page.jsx:49`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L49)
- E4 — save succeeds; clears error and refreshes: [`cockpit/src/pages/services-page.jsx:42`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L42)
- E5 — save rejected or fails: [`cockpit/src/pages/services-page.jsx:44`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L44)
- E6 — retry explicit save: [`cockpit/src/pages/services-page.jsx:49`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L49)
- E7 — load current document: [`cockpit/src/pages/services-page.jsx:37`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/services-page.jsx#L37)

## ID-05 Authentik proxy/application apply

**IMPLICIT — compensating remote transaction**

- **State owner:** `identity.ensureProxyApplication`
- **Representation:** provider/application/outpost snapshots and attempted/committed/restore-needed flags
- **Semantics:** Parametric for portal, Cockpit and setup launcher. On failure, discover ambiguous creates by exact reserved name/slug, restore outpost, then application, then provider; aggregate failures. Not the managed-services blueprint importer.

```mermaid
flowchart TD
    start((START))
    n0["Observe dependencies / snapshot"]
    n1["Provider mutation"]
    n2["Application mutation"]
    n3["Outpost mutation if needed"]
    n4["Applied"]
    n5["Compensate"]
    n6["Discover attempts"]
    n7["Restore outpost if touched"]
    n8["Restore/delete application"]
    n9["Restore/delete provider"]
    n10["Failed / compensated"]
    n11["Failed / incomplete rollback"]
    start --> n0
    n0 -->|"E1: all required reads done; create or update"| n1
    n1 -->|"E2: provider PK known; create/update app"| n2
    n2 -->|"E3: application committed; link provider/config patch"| n3
    n3 -->|"E4: apply returns nil"| n4
    n1 -->|"E5: create/patch error incl ambiguous"| n5
    n2 -->|"E6: create/patch error"| n5
    n3 -->|"E7: outpost update error"| n5
    n5 -->|"E8: possible successful POST despite missing response"| n6
    n6 -->|"E9: restore prior providers/config"| n7
    n7 -->|"E10: previous snapshot or created object"| n8
    n8 -->|"E11: previous snapshot or created object"| n9
    n9 -->|"E12: return original error"| n10
    n9 -->|"E13: aggregate failures"| n11
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10,n11 inferred
```

**Transition evidence**

- E1 — all required reads done; create or update: [`go/internal/identity/authentik.go:419`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L419)
- E2 — provider PK known; create/update app: [`go/internal/identity/authentik.go:443`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L443)
- E3 — application committed; link provider/config patch: [`go/internal/identity/authentik.go:453`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L453)
- E4 — apply returns nil: [`go/internal/identity/authentik.go:473`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L473)
- E5 — create/patch error incl ambiguous: [`go/internal/identity/authentik.go:472`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L472)
- E6 — create/patch error: [`go/internal/identity/authentik.go:472`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L472)
- E7 — outpost update error: [`go/internal/identity/authentik.go:472`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L472)
- E8 — possible successful POST despite missing response: [`go/internal/identity/authentik.go:486`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L486)
- E9 — restore prior providers/config: [`go/internal/identity/authentik.go:513`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L513)
- E10 — previous snapshot or created object: [`go/internal/identity/authentik.go:517`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L517)
- E11 — previous snapshot or created object: [`go/internal/identity/authentik.go:523`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L523)
- E12 — return original error: [`go/internal/identity/authentik.go:532`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L532)
- E13 — aggregate failures: [`go/internal/identity/authentik.go:528`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L528)

## ID-06 Runtime identity token handoff

**IMPLICIT — multi-authority credential workflow**

- **State owner:** `identity.ProvisionRuntimeToken + nassetup.installRuntimeIdentityToken`
- **Representation:** role/account/token ownership, provider token key, Keepass/runtime/boot file copies
- **Semantics:** Provider rotation and downstream storage/activation are separate effects; failure between them can require recovery. Role wait bounded; no local reversal of token mutation. First-run journal records identity-runtime-token.

```mermaid
flowchart TD
    start((START))
    n0["Automation account validated"]
    n1["Wait role"]
    n2["Failed"]
    n3["Grant automation role"]
    n4["Resolve outpost and token"]
    n5["Rotate token"]
    n6["Handoff tokens"]
    n7["KeePass updated"]
    n8["Runtime/boot token files updated"]
    n9["Activated"]
    n10["Failed / partial handoff"]
    start --> n0
    n0 -->|"E1: find automation role"| n1
    n1 -->|"E2: role absent; deadline remaining"| n1
    n1 -->|"E3: deadline expired"| n2
    n1 -->|"E4: fresh approval based on read"| n3
    n3 -->|"E5: one embedded outpost; validate token owner"| n4
    n4 -->|"E6: existing valid or create; SetTokenKey"| n5
    n5 -->|"E7: return pair on success"| n6
    n6 -->|"E8: setup installs runtime inputs"| n7
    n7 -->|"E9: install each token"| n8
    n8 -->|"E10: run nas-secrets activate-stdin"| n9
    n5 -->|"E11: provider or downstream write error"| n10
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10 inferred
```

**Transition evidence**

- E1 — find automation role: [`go/internal/identity/authentik.go:766`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L766)
- E2 — role absent; deadline remaining: [`go/internal/identity/authentik.go:776`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L776)
- E3 — deadline expired: [`go/internal/identity/authentik.go:774`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L774)
- E4 — fresh approval based on read: [`go/internal/identity/authentik.go:787`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L787)
- E5 — one embedded outpost; validate token owner: [`go/internal/identity/authentik.go:729`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L729)
- E6 — existing valid or create; SetTokenKey: [`go/internal/identity/authentik.go:832`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L832)
- E7 — return pair on success: [`go/internal/identity/authentik.go:839`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L839)
- E8 — setup installs runtime inputs: [`go/internal/nassetup/bootstrap.go:218`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L218)
- E9 — install each token: [`go/internal/nassetup/bootstrap.go:233`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L233)
- E10 — run nas-secrets activate-stdin: [`go/internal/nassetup/bootstrap.go:245`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L245)
- E11 — provider or downstream write error: [`go/internal/identity/authentik.go:836`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L836)

## ID-07 Boot identity database regeneration

**IMPLICIT — destructive recovery-gated workflow**

- **State owner:** `nassetup.regenerateBootIdentityDatabases`
- **Representation:** sync timer snapshot, stopped services, cleared boot DB dirs
- **Semantics:** This is an independently failure-relevant subworkflow of first-run. Pauses timers before stopping sync/services; clears boot-side state; restarts selector/secrets; restarts only previously active timers after success. Failure does not automatically restart triggers; first-run journal marks manual recovery.

```mermaid
flowchart TD
    start((START))
    n0["Boot identities active"]
    n1["Timer snapshot"]
    n2["Timers paused"]
    n3["Sync jobs stopped"]
    n4["Identity stack stopped"]
    n5["Boot DBs cleared"]
    n6["Bootstrap roots regenerated"]
    n7["Previously active timers resumed"]
    n8["Regenerated"]
    n9["Manual recovery required"]
    start --> n0
    n0 -->|"E1: read TriggeredBy and record active timers"| n1
    n1 -->|"E2: stop timer set"| n2
    n2 -->|"E3: stop sync services"| n3
    n3 -->|"E4: stop Authentik/Postgres/bootstrap units"| n4
    n4 -->|"E5: clear boot-side service paths"| n5
    n5 -->|"E6: reset failed units and start selector/secrets"| n6
    n6 -->|"E7: start only saved timers"| n7
    n7 -->|"E8: return proof result"| n8
    n2 -->|"E9: fail in destructive phase"| n9
    n3 -->|"E10: failed stop"| n9
    n4 -->|"E11: failed clear"| n9
    n5 -->|"E12: failed regenerate"| n9
    n6 -->|"E13: failed timer resume"| n9
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9 inferred
```

**Transition evidence**

- E1 — read TriggeredBy and record active timers: [`go/internal/nassetup/bootstrap.go:77`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L77)
- E2 — stop timer set: [`go/internal/nassetup/bootstrap.go:90`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L90)
- E3 — stop sync services: [`go/internal/nassetup/bootstrap.go:94`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L94)
- E4 — stop Authentik/Postgres/bootstrap units: [`go/internal/nassetup/bootstrap.go:105`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L105)
- E5 — clear boot-side service paths: [`go/internal/nassetup/bootstrap.go:109`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L109)
- E6 — reset failed units and start selector/secrets: [`go/internal/nassetup/bootstrap.go:117`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L117)
- E7 — start only saved timers: [`go/internal/nassetup/bootstrap.go:125`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L125)
- E8 — return proof result: [`go/internal/nassetup/bootstrap.go:129`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L129)
- E9 — fail in destructive phase: [`go/internal/nassetup/firstrun.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L491)
- E10 — failed stop: [`go/internal/nassetup/firstrun.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L491)
- E11 — failed clear: [`go/internal/nassetup/firstrun.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L491)
- E12 — failed regenerate: [`go/internal/nassetup/firstrun.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L491)
- E13 — failed timer resume: [`go/internal/nassetup/firstrun.go:491`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L491)

## ID-08 Bootstrap authority retirement

**IMPLICIT — irreversible credential/identity workflow**

- **State owner:** `nassetup.retireBootstrapRuntime + identity.RetireBootstrapAdministrator`
- **Representation:** bootstrap user, secret entries, environment, replacement administrator verification
- **Semantics:** Setup application retirement precedes this workflow in SET-01. Verify replacement explicitly enabled admin, delete reserved bootstrap user; scrub KeePass bootstrap material and boot environment before activation can recreate it. Failures are manual-recovery journal outcomes; not rollback of deletion.

```mermaid
flowchart TD
    start((START))
    n0["Bootstrap authority active"]
    n1["Replacement verified"]
    n2["Bootstrap user absent"]
    n3["KeePass bootstrap material removed"]
    n4["Boot environment scrubbed"]
    n5["Runtime reactivated"]
    n6["Manual recovery required"]
    start --> n0
    n0 -->|"E1: nonreserved enabled explicit admin checked"| n1
    n1 -->|"E2: approved deletion of bootstrap user if present"| n2
    n2 -->|"E3: run retire-authentik-bootstrap-stdin"| n3
    n3 -->|"E4: remove bootstrap environment variables"| n4
    n4 -->|"E5: run activate-stdin"| n5
    n2 -->|"E6: failure removing old authority"| n6
    n3 -->|"E7: scrub failure"| n6
    n4 -->|"E8: activation failure"| n6
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6 inferred
```

**Transition evidence**

- E1 — nonreserved enabled explicit admin checked: [`go/internal/identity/authentik.go:952`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L952)
- E2 — approved deletion of bootstrap user if present: [`go/internal/identity/authentik.go:968`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/authentik.go#L968)
- E3 — run retire-authentik-bootstrap-stdin: [`go/internal/nassetup/bootstrap.go:147`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L147)
- E4 — remove bootstrap environment variables: [`go/internal/nassetup/bootstrap.go:155`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L155)
- E5 — run activate-stdin: [`go/internal/nassetup/bootstrap.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L167)
- E6 — failure removing old authority: [`go/internal/nassetup/firstrun.go:565`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L565)
- E7 — scrub failure: [`go/internal/nassetup/firstrun.go:565`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L565)
- E8 — activation failure: [`go/internal/nassetup/firstrun.go:565`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L565)

## SEC-09 Boot-side identity authority selection

**IMPLICIT — distributed marker-driven credential lifecycle**

- **State owner:** `nas-bootstrap-runtime-select and secrets service`
- **Representation:** state.json, boot-side environment and token file, runtime environment and overlay
- **Semantics:** Boot services use boot-side identity DBs linked into /var/lib. Before setup uses persistent initial bootstrap credential; after setup derives ephemeral boot environment and only outpost token; activation overlays permanent credentials and invalidates locked-boot sessions. No automatic recreation of bootstrap after completion.

```mermaid
flowchart TD
    start((START))
    n0["Boot selector invoked"]
    n1["Refused"]
    n2["Boot-side storage linked"]
    n3["Bootstrap identity"]
    n4["Locked boot identity"]
    n5["Permanent identity overlay"]
    start --> n0
    n0 -->|"E1: populated authority destination blocks link replacement"| n1
    n0 -->|"E2: precheck all destinations, link selected roots"| n2
    n2 -->|"E3: setup marker absent, link environment/API token"| n3
    n2 -->|"E4: setup marker present; generate boot-scoped environment"| n4
    n4 -->|"E5: retain outpost token, retire boot API token"| n4
    n4 -->|"E6: runtime secret activation layers unlocked environment"| n5
    n3 -->|"E7: first-run installs permanent credential and activates"| n5
    n5 -->|"E8: next boot reselects links and runtime environment"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5 inferred
```

**Transition evidence**

- E1 — populated authority destination blocks link replacement: [`modules/nas/config/application-services.nix:644`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L644)
- E2 — precheck all destinations, link selected roots: [`modules/nas/config/application-services.nix:654`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L654)
- E3 — setup marker absent, link environment/API token: [`modules/nas/config/application-services.nix:663`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L663)
- E4 — setup marker present; generate boot-scoped environment: [`modules/nas/config/application-services.nix:671`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L671)
- E5 — retain outpost token, retire boot API token: [`modules/nas/config/application-services.nix:680`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L680)
- E6 — runtime secret activation layers unlocked environment: [`go/internal/nassecrets/activate.go:1250`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L1250)
- E7 — first-run installs permanent credential and activates: [`go/internal/nassetup/bootstrap.go:245`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/bootstrap.go#L245)
- E8 — next boot reselects links and runtime environment: [`modules/nas/config/application-services.nix:612`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L612)

## DATA-07 State authority path replacement

**IMPLICIT — local compensating file transaction**

- **State owner:** `stateio.replaceAuthority`
- **Representation:** work/replacement, previous path and hadPrevious flag
- **Semantics:** This is one authority within DATA-01 restore. Copy candidate first, move old destination if present, then rename candidate into place. On failed install restore previous name; after success previous removal failure is returned, not automatic swap-back.

```mermaid
flowchart TD
    start((START))
    n0["Destination snapshot"]
    n1["Candidate copied"]
    n2["Previous moved"]
    n3["Install candidate"]
    n4["Installed"]
    n5["Restore old name"]
    n6["Failed / compensation attempted"]
    n7["Previous removed / finished"]
    n8["Finished"]
    n9["Installed with cleanup error"]
    start --> n0
    n0 -->|"E1: preserve source tree + destination ownership/modes"| n1
    n1 -->|"E2: existing supported destination"| n2
    n1 -->|"E3: no prior destination"| n3
    n2 -->|"E4: candidate rename"| n3
    n3 -->|"E5: rename successful"| n4
    n3 -->|"E6: rename failure and hadPrevious"| n5
    n5 -->|"E7: errors joined"| n6
    n4 -->|"E8: remove previous if existed"| n7
    n4 -->|"E9: no prior"| n8
    n4 -->|"E10: previous removal returns error; candidate remains installed"| n9
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9 inferred
```

**Transition evidence**

- E1 — preserve source tree + destination ownership/modes: [`go/internal/stateio/authority.go:241`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L241)
- E2 — existing supported destination: [`go/internal/stateio/authority.go:251`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L251)
- E3 — no prior destination: [`go/internal/stateio/authority.go:247`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L247)
- E4 — candidate rename: [`go/internal/stateio/authority.go:258`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L258)
- E5 — rename successful: [`go/internal/stateio/authority.go:258`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L258)
- E6 — rename failure and hadPrevious: [`go/internal/stateio/authority.go:260`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L260)
- E7 — errors joined: [`go/internal/stateio/authority.go:260`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L260)
- E8 — remove previous if existed: [`go/internal/stateio/authority.go:265`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L265)
- E9 — no prior: [`go/internal/stateio/authority.go:247`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L247)
- E10 — previous removal returns error; candidate remains installed: [`go/internal/stateio/authority.go:265`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/stateio/authority.go#L265)

## RES-03 Privileged subprocess termination

**IMPLICIT — delegated process lifetime**

- **State owner:** `cmdexec.OS.run / spawnAndWait`
- **Representation:** exec.Cmd, started, optional process group, wait delay, secret pipe, result
- **Semantics:** Delegates native process state to os/exec. Start failure 127; cancellation SIGTERM with grace; group cleanup on SIGKILL with cancelled context; stdin destroyed on return. No claim arbitrary child process can rollback.

```mermaid
flowchart TD
    start((START))
    n0["Command constructed"]
    n1["Start attempted"]
    n2["Start failed"]
    n3["Running / optional pipe feed"]
    n4["Exited"]
    n5["Termination requested"]
    n6["Killed / group cleanup if configured"]
    n7["Returned outcome"]
    start --> n0
    n0 -->|"E1: native cmd constructed, set wait delay"| n1
    n1 -->|"E2: cmd.Start error"| n2
    n1 -->|"E3: start succeeds"| n3
    n3 -->|"E4: wait returns"| n4
    n3 -->|"E5: context cancellation SIGTERM"| n5
    n5 -->|"E6: process terminates during grace"| n4
    n5 -->|"E7: SIGKILL and context cancelled"| n6
    n6 -->|"E8: kill remaining coordinator group"| n4
    n4 -->|"E9: wait, join feed, classify code; context error if cancelled"| n7
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7 inferred
```

**Transition evidence**

- E1 — native cmd constructed, set wait delay: [`go/internal/cmdexec/cmdexec.go:610`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L610)
- E2 — cmd.Start error: [`go/internal/cmdexec/cmdexec.go:546`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L546)
- E3 — start succeeds: [`go/internal/cmdexec/cmdexec.go:552`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L552)
- E4 — wait returns: [`go/internal/cmdexec/cmdexec.go:561`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L561)
- E5 — context cancellation SIGTERM: [`go/internal/cmdexec/cmdexec.go:545`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L545)
- E6 — process terminates during grace: [`go/internal/cmdexec/cmdexec.go:561`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L561)
- E7 — SIGKILL and context cancelled: [`go/internal/cmdexec/cmdexec.go:653`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L653)
- E8 — kill remaining coordinator group: [`go/internal/cmdexec/cmdexec.go:655`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L655)
- E9 — wait, join feed, classify code; context error if cancelled: [`go/internal/cmdexec/cmdexec.go:663`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L663)

## UI-08 Wizard navigation

**IMPLICIT — library-delegated UI navigation**

- **State owner:** `PatternFly Wizard`
- **Representation:** WizardStep ids and library navigation
- **Semantics:** Only the three configured screens belong to the repo. Navigation does not imply actual completion; backend submit validates fields independently. Back actions handled by library/useWizardContext.

```mermaid
flowchart TD
    start((START))
    n0["Admin Account"]
    n1["Storage"]
    n2["Confirm and Reboot"]
    start --> n0
    n0 -->|"E1: next wizard screen"| n1
    n1 -->|"E2: back wizard screen"| n0
    n1 -->|"E3: next wizard screen"| n2
    n2 -->|"E4: back navigation"| n1
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2 inferred
```

**Transition evidence**

- E1 — next wizard screen: [`setup/first-run-wizard/src/index.jsx:129`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L129)
- E2 — back wizard screen: [`setup/first-run-wizard/src/index.jsx:119`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L119)
- E3 — next wizard screen: [`setup/first-run-wizard/src/index.jsx:144`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/index.jsx#L144)
- E4 — back navigation: [`setup/first-run-wizard/src/steps/ConfirmStep.jsx:95`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/ConfirmStep.jsx#L95)

## UI-09 Privileged action confirmation

**IMPLICIT — client modal workflow**

- **State owner:** `Cockpit OperationsPage`
- **Representation:** pending action and lastResult; mutation hook
- **Semantics:** Confirmation only in client; server admission/lifecycle separate. Result reported by operation call.

```mermaid
flowchart TD
    start((START))
    n0["No confirmation"]
    n1["Confirmation pending"]
    n2["Running request"]
    start --> n0
    n0 -->|"E1: choose action"| n1
    n1 -->|"E2: cancel or close"| n0
    n1 -->|"E3: user confirms"| n2
    n2 -->|"E4: success clears modal and stores result"| n0
    n2 -->|"E5: failure leaves selected pending action (mutate throws)"| n1
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2 inferred
```

**Transition evidence**

- E1 — choose action: [`cockpit/src/pages/operations-page.jsx:27`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/operations-page.jsx#L27)
- E2 — cancel or close: [`cockpit/src/pages/operations-page.jsx:27`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/operations-page.jsx#L27)
- E3 — user confirms: [`cockpit/src/pages/operations-page.jsx:62`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/operations-page.jsx#L62)
- E4 — success clears modal and stores result: [`cockpit/src/pages/operations-page.jsx:28`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/operations-page.jsx#L28)
- E5 — failure leaves selected pending action (mutate throws): [`cockpit/src/pages/operations-page.jsx:29`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/operations-page.jsx#L29)

## UI-10 Update/source action confirmation

**IMPLICIT — client inline decision workflow**

- **State owner:** `Cockpit SourcePage`
- **Representation:** confirmOperation + result; mutation hook
- **Semantics:** Source status/diff/log are read-only. Update actions have separate authorization and backend OPS-03. UI confirmation is not an appliance state.

```mermaid
flowchart TD
    start((START))
    n0["No confirmation"]
    n1["Confirmation pending"]
    n2["Request running"]
    start --> n0
    n0 -->|"E1: select update action"| n1
    n1 -->|"E2: cancel confirmation"| n0
    n1 -->|"E3: confirm clears modal then calls runUpdate"| n2
    n2 -->|"E4: modal already cleared at submission; action returns or hook reports error"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2 inferred
```

**Transition evidence**

- E1 — select update action: [`cockpit/src/pages/source-page.jsx:154`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/source-page.jsx#L154)
- E2 — cancel confirmation: [`cockpit/src/pages/source-page.jsx:163`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/source-page.jsx#L163)
- E3 — confirm clears modal then calls runUpdate: [`cockpit/src/pages/source-page.jsx:177`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/source-page.jsx#L177)
- E4 — modal already cleared at submission; action returns or hook reports error: [`cockpit/src/pages/source-page.jsx:58`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/src/pages/source-page.jsx#L58)

## V2-17 Native firewalld policy projection

**IMPLICIT — native reconciliation workflow**

- **State owner:** `nas-v2 reconcileFirewall`
- **Representation:** manifest and ordered owned permanent objects, live runtime
- **Semantics:** Stateless native projection. Clear owned objects, write permanent policy, check config, reload then verify. No local compensation after clear; outer V2-04 guard covers failures.

```mermaid
flowchart TD
    start((START))
    n0["Manifest read"]
    n1["Admitted"]
    n2["Rejected"]
    n3["Owned objects cleared"]
    n4["Permanent objects written"]
    n5["Validated/reloaded"]
    n6["Verified"]
    n7["Outer failure"]
    start --> n0
    n0 -->|"E1: manifest parsed, sorted, policy admission"| n1
    n0 -->|"E2: read/admission error"| n2
    n1 -->|"E3: delete owned objects"| n3
    n3 -->|"E4: apply ordered command list"| n4
    n4 -->|"E5: check-config and reload native runtime"| n5
    n5 -->|"E6: readback verification"| n6
    n1 -->|"E7: clear fails"| n7
    n3 -->|"E8: write fails"| n7
    n4 -->|"E9: check/reload fails"| n7
    n5 -->|"E10: verify fails"| n7
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7 inferred
```

**Transition evidence**

- E1 — manifest parsed, sorted, policy admission: [`go/cmd/nas-v2/firewall.go:355`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L355)
- E2 — read/admission error: [`go/cmd/nas-v2/firewall.go:355`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L355)
- E3 — delete owned objects: [`go/cmd/nas-v2/firewall.go:359`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L359)
- E4 — apply ordered command list: [`go/cmd/nas-v2/firewall.go:365`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L365)
- E5 — check-config and reload native runtime: [`go/cmd/nas-v2/firewall.go:370`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L370)
- E6 — readback verification: [`go/cmd/nas-v2/firewall.go:375`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L375)
- E7 — clear fails: [`go/cmd/nas-v2/firewall.go:359`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L359)
- E8 — write fails: [`go/cmd/nas-v2/firewall.go:365`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L365)
- E9 — check/reload fails: [`go/cmd/nas-v2/firewall.go:370`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L370)
- E10 — verify fails: [`go/cmd/nas-v2/firewall.go:375`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/firewall.go#L375)

## V2-18 Managed VM native lifecycle

**IMPLICIT — native delegated lifecycle**

- **State owner:** `nas-v2 vm-start / vm-stop + libvirt`
- **Representation:** virsh domstate, domain existence, shutdown timeout
- **Semantics:** vm-start uses virsh create with descriptor. vm-stop treats absent/shut off as success, requests graceful shutdown, polls until stopped; refuses timeout rather than force-destroying. Actual libvirt states and guest behavior are external.

```mermaid
flowchart TD
    start((START))
    n0["Domain absent / shut off"]
    n1["Create requested"]
    n2["Native running / accepted"]
    n3["Failed"]
    n4["Shutdown requested"]
    n5["Polling stop"]
    n6["Graceful shutdown failed"]
    start --> n0
    n0 -->|"E1: vm-start descriptor valid"| n1
    n1 -->|"E2: virsh create returns success"| n2
    n1 -->|"E3: virsh error"| n3
    n2 -->|"E4: vm-stop sees not stopped; asks shutdown"| n4
    n4 -->|"E5: bounded wait"| n5
    n5 -->|"E6: still running, delay"| n5
    n5 -->|"E7: observed stopped"| n0
    n5 -->|"E8: timeout/cancellation/error"| n6
    n0 -->|"E9: vm-stop no-op"| n0
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6 inferred
```

**Transition evidence**

- E1 — vm-start descriptor valid: [`go/cmd/nas-v2/libvirt.go:134`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L134)
- E2 — virsh create returns success: [`go/cmd/nas-v2/libvirt.go:134`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L134)
- E3 — virsh error: [`go/cmd/nas-v2/libvirt.go:52`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L52)
- E4 — vm-stop sees not stopped; asks shutdown: [`go/cmd/nas-v2/libvirt.go:88`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L88)
- E5 — bounded wait: [`go/cmd/nas-v2/libvirt.go:93`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L93)
- E6 — still running, delay: [`go/cmd/nas-v2/libvirt.go:101`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L101)
- E7 — observed stopped: [`go/cmd/nas-v2/libvirt.go:95`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L95)
- E8 — timeout/cancellation/error: [`go/cmd/nas-v2/libvirt.go:106`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L106)
- E9 — vm-stop no-op: [`go/cmd/nas-v2/libvirt.go:85`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/libvirt.go#L85)

## V2-19 One-shot desired-state seed

**IMPLICIT — marker-gated authority initialization**

- **State owner:** `nas-v2 seedAuthority`
- **Representation:** seed marker, stub services.yaml, authority lock
- **Semantics:** Only seeds the exact empty V3 stub while marker present; existing non-stub is never overwritten, marker removed. Failure after write before marker removal is safe on next run: non-stub branch removes marker.

```mermaid
flowchart TD
    start((START))
    n0["Marker observed"]
    n1["Already initialized"]
    n2["Check stub"]
    n3["Existing edits preserved"]
    n4["Compile seed"]
    n5["Seed installed"]
    n6["Initialized"]
    n7["Failed / no seed"]
    start --> n0
    n0 -->|"E1: marker absent"| n1
    n0 -->|"E2: regular marker; parse desired"| n2
    n2 -->|"E3: not exact seed stub; remove marker"| n3
    n2 -->|"E4: stub matches"| n4
    n4 -->|"E5: atomic replace authority under lock"| n5
    n5 -->|"E6: remove durable marker"| n6
    n5 -->|"E7: marker removal fails, retry observes non-stub"| n0
    n4 -->|"E8: invalid seed compile"| n7
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7 inferred
```

**Transition evidence**

- E1 — marker absent: [`go/cmd/nas-v2/bootstrap.go:132`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L132)
- E2 — regular marker; parse desired: [`go/cmd/nas-v2/bootstrap.go:137`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L137)
- E3 — not exact seed stub; remove marker: [`go/cmd/nas-v2/bootstrap.go:148`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L148)
- E4 — stub matches: [`go/cmd/nas-v2/bootstrap.go:159`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L159)
- E5 — atomic replace authority under lock: [`go/cmd/nas-v2/bootstrap.go:163`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L163)
- E6 — remove durable marker: [`go/cmd/nas-v2/bootstrap.go:149`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L149)
- E7 — marker removal fails, retry observes non-stub: [`go/cmd/nas-v2/bootstrap.go:166`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L166)
- E8 — invalid seed compile: [`go/cmd/nas-v2/bootstrap.go:159`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/bootstrap.go#L159)

## SEC-10 Unlock socket admission

**IMPLICIT — bounded native connection lifecycle**

- **State owner:** `unlockapi.PeerListener and gatedConn`
- **Representation:** SO_PEERCRED identity, count n, closed flag
- **Semantics:** Only allowed Unix peer UID and available connection slot admitted; Close releases count once even if called repeatedly. Distinct from unlock request throttle (SEC-04).

```mermaid
flowchart TD
    start((START))
    n0["Incoming peer"]
    n1["Rejected and closed"]
    n2["Admitted"]
    n3["Closed / slot freed"]
    start --> n0
    n0 -->|"E1: no peer credential or not allowed"| n1
    n0 -->|"E2: connection limit exhausted"| n1
    n0 -->|"E3: allowed UID and increment count"| n2
    n2 -->|"E4: first Close marks closed; count leave"| n3
    n3 -->|"E5: repeat Close does not release slot again"| n3
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3 inferred
```

**Transition evidence**

- E1 — no peer credential or not allowed: [`go/internal/unlockapi/server.go:758`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L758)
- E2 — connection limit exhausted: [`go/internal/unlockapi/server.go:779`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L779)
- E3 — allowed UID and increment count: [`go/internal/unlockapi/server.go:782`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L782)
- E4 — first Close marks closed; count leave: [`go/internal/unlockapi/server.go:728`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L728)
- E5 — repeat Close does not release slot again: [`go/internal/unlockapi/server.go:738`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L738)

## UI-11 Storage-plan form request

**IMPLICIT — client async lifecycle**

- **State owner:** `StoragePlanForm.jsx`
- **Representation:** options, devices, topology, busy, error
- **Semantics:** Creates plan only; no disk mutation until backend first-start worker. Use SET-06 for actual storage operation.

```mermaid
flowchart TD
    start((START))
    n0["Inspecting storage options"]
    n1["Options available"]
    n2["Error"]
    n3["Submitting plan"]
    n4["Plan returned"]
    start --> n0
    n0 -->|"E1: fetch options success"| n1
    n0 -->|"E2: fetch options failed"| n2
    n1 -->|"E3: create reviewed plan POST; busy true"| n3
    n3 -->|"E4: onCreated callback"| n4
    n3 -->|"E5: request error, clear busy"| n2
    n2 -->|"E6: retry if options available"| n3
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4 inferred
```

**Transition evidence**

- E1 — fetch options success: [`setup/first-run-wizard/src/steps/StoragePlanForm.jsx:15`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/StoragePlanForm.jsx#L15)
- E2 — fetch options failed: [`setup/first-run-wizard/src/steps/StoragePlanForm.jsx:17`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/StoragePlanForm.jsx#L17)
- E3 — create reviewed plan POST; busy true: [`setup/first-run-wizard/src/steps/StoragePlanForm.jsx:23`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/StoragePlanForm.jsx#L23)
- E4 — onCreated callback: [`setup/first-run-wizard/src/steps/StoragePlanForm.jsx:34`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/StoragePlanForm.jsx#L34)
- E5 — request error, clear busy: [`setup/first-run-wizard/src/steps/StoragePlanForm.jsx:17`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/StoragePlanForm.jsx#L17)
- E6 — retry if options available: [`setup/first-run-wizard/src/steps/StoragePlanForm.jsx:23`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/src/steps/StoragePlanForm.jsx#L23)

## ID-09 Identity approval read consumption

**IMPLICIT — single-use authorization source**

- **State owner:** `identityplan.Read.grant`
- **Representation:** Read.spent boolean, serial; approval minted from observation
- **Semantics:** The grant consumes the read independently of Approval.Take; denied preconditions before grant do not necessarily spend it. A granted approval still needs Take (ID-04).

```mermaid
flowchart TD
    start((START))
    n0["Fresh read"]
    n1["Spent read"]
    start --> n0
    n0 -->|"E1: grant sets spent and returns approval"| n1
    n1 -->|"E2: repeated grant returns Spent"| n1
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1 inferred
```

**Transition evidence**

- E1 — grant sets spent and returns approval: [`go/internal/identityplan/approval.go:161`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan/approval.go#L161)
- E2 — repeated grant returns Spent: [`go/internal/identityplan/approval.go:158`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityplan/approval.go#L158)

## SET-09 First-run recovery admission

**IMPLICIT — implicit guarded recovery protocol**

- **State owner:** `nassetup.reconcileFirstRun / reconcileVerifiedStorageRetry / verifyJournalPasswordInputs`
- **Representation:** Journal workflow, fingerprint, passwordVerifier, storageMutation and actual storage proof
- **Semantics:** Operator acknowledgement is not rollback or unconditional permission: running storage units and missing original pool block acknowledgement. Verified automatic recovery applies only to the specific interrupted storage step with matching fingerprint and no recorded mutation. The original passwords remain required once the journal has started.

```mermaid
flowchart TD
    start((START))
    n0["Interrupted first-run"]
    n1["Check storage units"]
    n2["Blocked recovery attempt"]
    n3["Check original pool"]
    n4["Check journal recovery state"]
    n5["manual-recovery-required"]
    n6["reconciled"]
    n7["Check original inputs"]
    n8["Open existing journal"]
    n9["Check storage proof and fingerprints"]
    n10["Resume typed execution"]
    start --> n0
    n0 -->|"E1: operator requests acknowledgement for interrupted storage"| n1
    n1 -->|"E2: storage host unit still running"| n2
    n1 -->|"E3: units stopped; mutation unknown or create"| n3
    n3 -->|"E4: original pool absent"| n2
    n3 -->|"E5: original pool exists"| n4
    n1 -->|"E6: known non-create mutation; pool check not required"| n4
    n0 -->|"E7: non-storage recovery acknowledgement"| n4
    n4 -->|"E8: running interrupted storage; record mutation and failed step"| n5
    n4 -->|"E9: existing matching journal already awaits recovery"| n5
    n4 -->|"E10: acknowledgement refused for missing, foreign or wrong-state journal"| n2
    n5 -->|"E11: operator acknowledgement persisted"| n6
    n0 -->|"E12: rerun first-run using original inputs"| n7
    n6 -->|"E13: rerun after operator acknowledgement"| n7
    n6 -->|"E14: verified recovery in same invocation; continue with primary fingerprint"| n8
    n7 -->|"E15: missing required verifier or differing passwords"| n2
    n7 -->|"E16: password verifier accepted"| n9
    n9 -->|"E17: known fingerprints do not match"| n2
    n9 -->|"E18: verified unrecorded storage completed; record step and new fingerprint"| n6
    n9 -->|"E19: no special storage recovery necessary or safe fingerprint adjusted"| n8
    n8 -->|"E20: Open rejects incomplete conflicting or manual-recovery state"| n2
    n8 -->|"E21: Open succeeds"| n10
    n2 -->|"E22: operator retries after addressing refusal"| n0
    classDef literal fill:#dbeafe,stroke:#2563eb,color:#172554
    class n5,n6 literal
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n7,n8,n9,n10 inferred
```

**Transition evidence**

- E1 — operator requests acknowledgement for interrupted storage: [`go/internal/nassetup/journal.go:461`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L461)
- E2 — storage host unit still running: [`go/internal/nassetup/journal.go:466`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L466)
- E3 — units stopped; mutation unknown or create: [`go/internal/nassetup/journal.go:469`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L469)
- E4 — original pool absent: [`go/internal/nassetup/journal.go:475`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L475)
- E5 — original pool exists: [`go/internal/nassetup/journal.go:475`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L475)
- E6 — known non-create mutation; pool check not required: [`go/internal/nassetup/journal.go:469`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L469)
- E7 — non-storage recovery acknowledgement: [`go/internal/nassetup/journal.go:493`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L493)
- E8 — running interrupted storage; record mutation and failed step: [`go/internal/nassetup/journal.go:488`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L488)
- E9 — existing matching journal already awaits recovery: [`go/internal/opjournal/opjournal.go:126`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L126)
- E10 — acknowledgement refused for missing, foreign or wrong-state journal: [`go/internal/opjournal/opjournal.go:177`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L177)
- E11 — operator acknowledgement persisted: [`go/internal/opjournal/opjournal.go:183`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L183)
- E12 — rerun first-run using original inputs: [`go/internal/nassetup/firstrun.go:312`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L312)
- E13 — rerun after operator acknowledgement: [`go/internal/nassetup/firstrun.go:312`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L312)
- E14 — verified recovery in same invocation; continue with primary fingerprint: [`go/internal/nassetup/firstrun.go:320`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L320)
- E15 — missing required verifier or differing passwords: [`go/internal/nassetup/firstrun.go:120`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L120)
- E16 — password verifier accepted: [`go/internal/nassetup/firstrun.go:315`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L315)
- E17 — known fingerprints do not match: [`go/internal/nassetup/firstrun.go:156`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L156)
- E18 — verified unrecorded storage completed; record step and new fingerprint: [`go/internal/nassetup/firstrun.go:167`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L167)
- E19 — no special storage recovery necessary or safe fingerprint adjusted: [`go/internal/nassetup/firstrun.go:322`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L322)
- E20 — Open rejects incomplete conflicting or manual-recovery state: [`go/internal/opjournal/opjournal.go:136`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournal/opjournal.go#L136)
- E21 — Open succeeds: [`go/internal/nassetup/firstrun.go:345`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L345)
- E22 — operator retries after addressing refusal: [`go/internal/nassetup/journal.go:456`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L456)

## SET-10 First-run durable completion recovery

**IMPLICIT — implicit multi-authority crash recovery protocol**

- **State owner:** `nassetup.FirstRun / finalState / finishInterruptedSetupJournal`
- **Representation:** setupReport, final-state step, top-level journal, first-start status, protected service target
- **Semantics:** The report, journal step, journal completion and status publication are separate durable actions. The final report plus matching plan prevents initial identity/storage replay. A complete journal with missing report also refuses a new initialization. Recovery accepts only absent or complete journal or matching first-run journal in pending/running/resuming; reconciled is not among the admitted recovery statuses, so do not assume acknowledgement automatically resolves this crash window.

```mermaid
flowchart TD
    start((START))
    n0["Final stage pending"]
    n1["Report written"]
    n2["Final step recorded"]
    n3["Blocked completion"]
    n4["Journal complete"]
    n5["Status published"]
    n6["Start protected target"]
    n7["Completed return"]
    n8["Re-entry checks"]
    n9["Inspect journal"]
    n10["Journal repaired"]
    start --> n0
    n0 -->|"E1: write final setup report inside journaled step"| n1
    n1 -->|"E2: runStage records successful step"| n2
    n2 -->|"E3: report postcondition fails; fail journal manually"| n3
    n2 -->|"E4: persist top-level completion"| n4
    n4 -->|"E5: publish first-start status"| n5
    n5 -->|"E6: release operation lock then start services"| n6
    n6 -->|"E7: target active; return report"| n7
    n6 -->|"E8: target did not become active"| n3
    n1 -->|"E9: report persists with interrupted journal; same-plan retry"| n8
    n2 -->|"E10: crash before journal completion"| n8
    n4 -->|"E11: crash before status publication or target start"| n8
    n3 -->|"E12: retry first run with persisted report"| n8
    n8 -->|"E13: completed report digest differs"| n3
    n8 -->|"E14: matching plan; finalize only interrupted journal"| n9
    n9 -->|"E15: foreign workflow or not pending/running/resuming"| n3
    n9 -->|"E16: journal missing or complete; no recovery write needed"| n6
    n9 -->|"E17: finish missing final-state record and complete journal"| n10
    n10 -->|"E18: return original recorded report after releasing lock"| n6
    n6 -->|"E19: recorded report recovery republishes status after target active"| n7
    n4 -->|"E20: report subsequently missing; completed journal blocks new initialization"| n3
    classDef inferred fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class n0,n1,n2,n3,n4,n5,n6,n7,n8,n9,n10 inferred
```

**Transition evidence**

- E1 — write final setup report inside journaled step: [`go/internal/nassetup/firstrun.go:660`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L660)
- E2 — runStage records successful step: [`go/internal/nassetup/firstrun.go:56`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L56)
- E3 — report postcondition fails; fail journal manually: [`go/internal/nassetup/firstrun.go:665`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L665)
- E4 — persist top-level completion: [`go/internal/nassetup/firstrun.go:674`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L674)
- E5 — publish first-start status: [`go/internal/nassetup/firstrun.go:683`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L683)
- E6 — release operation lock then start services: [`go/internal/nassetup/firstrun.go:831`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L831)
- E7 — target active; return report: [`go/internal/nassetup/firstrun.go:59`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L59)
- E8 — target did not become active: [`go/internal/nassetup/firstrun.go:839`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L839)
- E9 — report persists with interrupted journal; same-plan retry: [`go/internal/nassetup/firstrun.go:812`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L812)
- E10 — crash before journal completion: [`go/internal/nassetup/firstrun.go:812`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L812)
- E11 — crash before status publication or target start: [`go/internal/nassetup/firstrun.go:812`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L812)
- E12 — retry first run with persisted report: [`go/internal/nassetup/firstrun.go:812`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L812)
- E13 — completed report digest differs: [`go/internal/nassetup/firstrun.go:819`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L819)
- E14 — matching plan; finalize only interrupted journal: [`go/internal/nassetup/firstrun.go:822`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L822)
- E15 — foreign workflow or not pending/running/resuming: [`go/internal/nassetup/journal.go:666`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L666)
- E16 — journal missing or complete; no recovery write needed: [`go/internal/nassetup/journal.go:125`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L125)
- E17 — finish missing final-state record and complete journal: [`go/internal/nassetup/journal.go:677`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L677), [`go/internal/nassetup/journal.go:681`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L681)
- E18 — return original recorded report after releasing lock: [`go/internal/nassetup/firstrun.go:825`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L825)
- E19 — recorded report recovery republishes status after target active: [`go/internal/nassetup/firstrun.go:843`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/firstrun.go#L843)
- E20 — report subsequently missing; completed journal blocks new initialization: [`go/internal/nassetup/journal.go:705`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/journal.go#L705)

## Deliberate exclusions

These code symbols are results, static configuration, selectors or observations unless explicitly included as a separate graph above; their mere existence does not imply a lifecycle.

- `nasdoctor.Status`: Diagnostic result enum; severity classification, no transition API. [`go/internal/nasdoctor/doctor.go:26`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasdoctor/doctor.go#L26)
- `nasstate.Status`: Per-entry capture outcome; restore may mark a copied entry skipped, not an independent lifecycle. [`go/internal/nasstate/types.go:186`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nasstate/types.go#L186)
- `txn.TargetState`: Native observation of protected target; used by SEC-01, not separately owned FSM. [`go/internal/txn/txn.go:131`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/txn/txn.go#L131)
- `nassecrets.Mode`: Sealed input choice SetupMode/RuntimeMode, not changing state. [`go/internal/nassecrets/activate.go:28`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassecrets/activate.go#L28)
- `setupkp.Mode / Outcome`: Invocation permission and return value; provisioning itself is SET-07. [`go/internal/setupkp/setupkp.go:27`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setupkp/setupkp.go#L27)
- `unlockapi.Outcome`: Request result enum; SEC-05 models actual request flow. [`go/internal/unlockapi/server.go:41`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/unlockapi/server.go#L41)
- `identityrule.Outcome`: HTTP classification, ID-03 models retries/ambiguity. [`go/internal/identityrule/retry.go:49`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identityrule/retry.go#L49)
- `oplockrule.Status`: Class-list validation result; OPS-01 is actual ownership protocol. [`go/internal/oplockrule/oplockrule.go:18`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/oplockrule/oplockrule.go#L18)
- `opjournalrule.Open/Acknowledge/Recover`: Decision functions guard actual transitions SET-02/03; verdicts are not stored states. [`go/internal/opjournalrule/opjournalrule.go:8`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/opjournalrule/opjournalrule.go#L8)
- `setuprule.Refusal / ApprovedDevices`: Device review decision/evidence, consumed by SET-06, not a state machine enum. [`go/internal/setuprule/devices.go:16`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/setuprule/devices.go#L16)
- `v2request.NodeDecision`: Budget validation decision; not a stateful service. [`go/internal/v2request/limits.go:8`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2request/limits.go#L8)
- `routerule.Step`: Route matching input step; evaluator is a pure policy, not persistent state. [`go/internal/routerule/routerule.go:39`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/routerule/routerule.go#L39)
- `cockpitapi.ServiceState`: Native systemd observation; display mapping V2-16 and native unit relationships in architecture-model.json. [`go/internal/cockpitapi/status.go:16`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cockpitapi/status.go#L16)
- `backupstatus.Status`: Computed read-only report; attempt/result lifecycle DATA-04, not health controller. [`go/internal/backupstatus/status.go:63`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/backupstatus/status.go#L63)
- `cmdexec.Mode, nasstate.RootMode`: Numeric file permission modes, not control modes. [`go/internal/cmdexec/cmdexec.go:68`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/cmdexec/cmdexec.go#L68)
- `identity.AccountJournalState`: Read-only journal projection; SET-02 / ID-01 owns transitions. [`go/internal/identity/journalstore.go:72`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/identity/journalstore.go#L72)
- `reconcileState`: Snapshot of committed unit topology. V2-08 is transactional control; snapshot has no phase enum. [`go/cmd/nas-v2/systemd_reconcile.go:54`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/systemd_reconcile.go#L54)
- `v2service faults and API validation enums`: Pure admission results; not a persistence protocol. [`go/internal/v2service/service.go:101`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/v2service/service.go#L101)
- `firstStartStatus`: Derived classifier SET-05; not the job machine SET-04. [`go/internal/nassetup/docs.go:123`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/internal/nassetup/docs.go#L123)
- `guardLive`: Read-only systemd timer/service observation; OPS-02 owns state. [`go/cmd/nas-v2/guard.go:33`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/guard.go#L33)

## Validation and limitations

All graph endpoints, source paths, line numbers and source anchor strings were checked against the pinned Git checkout. Each individual graph was independently laid out with Graphviz from the same transition data. This validates graph structure, not actual execution, transition completeness, or Mermaid rendering. No live appliance/VM was exercised.
