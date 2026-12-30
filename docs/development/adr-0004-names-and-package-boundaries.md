# ADR-0004: One name for each step of setup, and packages split by what they persist

## Status

Accepted (amended: see note on `control-plane root` below)

## Context

"Bootstrap" named the one-time Authentik administrator, the relocation of the
control plane, the creation of a dataset, the administrator of a new NAS and the
part of the credentials on the system disk. The setup of a new NAS was called
both first run and first start. Several workflow packages held decisions,
effects and the command line together.

## Decision

Each word has one meaning:

| Name | Meaning |
|---|---|
| first start | the setup of a new NAS, from the storage plan to the completion report |
| first login | the one-time password that lets the administrator open the setup page |
| setup administrator | the account of that login; setup retires it |
| bootstrap | only the one-time identity and token with which Authentik starts, in the names that Authentik uses for them |
| control-plane root | *(Amended)* Originally intended to move to the data pool after setup. **Current rule:** KeePassXC, Authentik, and PostgreSQL stay on the system partition under `/var/lib/nas-control-plane` and never move to the data pool, so they remain available at the locked-boot unlock boundary (see [invariants.md](invariants.md#storage)). |
| boot-side | on the system disk, and so available while the NAS is locked |

There are no aliases, because no NAS is installed yet.

A package is split when its parts decide about different things or persist
different records, not when it is long:

- A decision that needs no I/O is in a `*rule` package with a proof. The package
  that reads the facts and acts on the answer keeps no second copy of the rule.
- `storageplanrule` decides about disks and `firststartrule` about the steps and
  the evidence of setup. They share no state.
- `hardening.PeerUID` is the only place that reads the credential of a socket.
- `identity` stays one package. The Syncthing part works on the accounts that the
  Authentik part reads, with the same configuration, HTTP client and error type.
- `oplock`, `opjournal`, `setupconfig`, `setupkp` and `stateio` stay as they are:
  each owns one record or one file.

## Consequences

- A new step of setup gets a name from the table or a new word, never a second
  meaning of an old one.
- The same-origin checks of `unlockapi` and `cockpitapi` stay separate. The unlock
  page requires an `Origin` header; the setup and Cockpit API also accept a client
  that sends none, and compare ports.
