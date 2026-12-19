# Gobra verification requirements

This document specifies what the Gobra phase must prove about the Go control plane in `go/`, what it may trust, and how the work is split. The verifier setup, including the pinned image and module configuration, is described in [testing.md](testing.md#gobra-verification). Statements marked *probe* were checked against the pinned Gobra v26.09 image while this document was written.

Terms used below:

- **Crash freedom**: no panic from a nil dereference, an index or slice out of bounds, a failed type assertion without `ok`, division by zero, or an explicit `panic`. Integer overflow is **not** covered while `overflow` stays off (upstream gobra#1132).
- **Stub**: a trusted `.gobra` contract for a stdlib or third-party package (§4).
- **Trusted wrapper**: a function in a verified package marked `// @ trusted`, so that its body is not verified (§3, §5).
- **Hyper mode**: Gobra's information-flow mode, where a `low(e)` assertion states that `e` carries no secret data.

## 1. Scope

The invariants are quoted from [invariants.md](invariants.md) by heading and bullet.

### 1.1 Invariants realised in Go (in Gobra scope)

| Invariant (heading: text) | Go owner | Requirements |
|---|---|---|
| Secrets and privileged input: "Secrets must not appear in … command arguments … or environment variables" (argv/env part only) | `secret`, `cmdexec`, `keepass` | SEC-01..04, EXEC-01..04, KP-03 |
| Secrets and privileged input: "Secret stdin is one bounded nonempty line." | `secret`, `lineio` | SEC-05, LINE-01..03 |
| Secrets and privileged input: "KeePass database password is at least 16 characters, uses at least 6 distinct characters, and differs from the administrator password. Setup never deletes an existing KDBX …" | `secret`, `setupkp`, `hostfs` | SEC-06, SKP-01, FS-04 |
| Secrets and privileged input: "Resumable setup journals bind passwords only through a per-journal salted scrypt verifier" (binding only) | `secret` | SEC-08 |
| Secrets and privileged input: "Password files are absolute, private, regular, non-symlink files and are opened once." (Go-read key files) | `secret` | SEC-10, SEC-11 |
| Secrets and privileged input: "Root never follows a path inside a directory that a less-privileged service owns … descriptor walks with `O_NOFOLLOW`" | `hostfs`, `secret`, `stateio` | FS-01, FS-02, SEC-11, STATE-06 |
| Secrets and privileged input: "Long setup operations use pre-authorized, noninteractive sudo; payload stdin must never be consumed by sudo." | `cmdexec`, `setupkp`, `nassecrets` | EXEC-02, EXEC-03, SKP-02 |
| Secrets and privileged input: "Root activation opens transaction parents without following symlinks and swaps entries with `renameat2(RENAME_NOREPLACE)`. If rollback cannot remove the live tree, it preserves recovery material and exits 125." | `txn`, `hostfs` | TXN-01..08, FS-03 |
| Secrets and privileged input: "Setup moves a KDBX aside with `RENAME_NOREPLACE` … creates a non-replacing hard link before unlinking the old name." | `hostfs`, `setupkp` | FS-04, SKP-01 |
| Secrets and privileged input: "The Go KeePass commands disable process dumps and set the soft and hard core limits to zero before reading secret input." | `hardening`, `cmd/*` | HARD-01, HARD-02 |
| Secrets and privileged input: "After setup, the only Authentik credential on the system partition is the embedded-outpost token … activation retires the first-boot plaintext copies." | `nassecrets` | ACT-04, ACT-09 |
| Locked boot: "`nas-unlock-api` accepts one bounded password as the raw request body, requires a same-origin request, serializes attempts, backs off after failures, and passes the password to `nas-secrets activate-stdin` on stdin." | `unlockapi`, `cmd/nas-unlock-api` | UNL-01..11 |
| Locked boot: "CopyParty, Cockpit, and protected services remain stopped until secret activation and storage validation succeed." (activation side) | `nassecrets`, `txn` | ACT-03, TXN-03 |
| Authorization: "Cockpit privileged actions use a fixed allow-list and validated arguments." (Go dispatcher) | `cmd/nas-cockpit-api` | CKP-01..05 |
| Authorization: `nas_admin` and same-origin checks (defence in depth behind Caddy) | `unlockapi` | UNL-01..03 |
| Storage: "New pool creation requires explicit destructive opt-in and exact confirmation of every unique block device. Mounted devices, swap devices, and their backing parents or active holders must be rejected before wiping or pool creation." | `internal/setuprule` (approval), `cmd/nas-setup-storage` (recheck) | SET-02, STO-01..05 |
| Storage: "Dataset mount guards must verify the exact dataset and mountpoint before protected services start." (unlock helper) | `cmd/nas-zfs` | ZFS-01, ZFS-04 |
| Sources of truth: "Syncthing owns its runtime configuration; the reconciler modifies only reserved `nas-*` objects." | `identityrule`, `identityplan` | IDN-02, IDN-06, IDN-09, IDN-12 |
| Sources of truth: "Authentik owns human identities, passwords, MFA, groups …" (what the reconciler may change there) | `identityrule`, `identityplan` | IDN-01, IDN-04, IDN-05, IDN-08, IDN-09..11 |
| Mutable appliance state: `nas-state` "guarded restore boundary" (Go file I/O, HMAC check and per-authority replace) | `nasstate`, `stateio` | STATE-01, STATE-03..06 |
| Managed Services file transactions and publication: staging, read-back, authority snapshot, rollback | `v2apply`, `v2request`, `cmd/nas-v2` | V2-01..05, V2-12, V2-14 |

### 1.2 Enforced elsewhere (out of Gobra scope)

| Invariant | Enforced by |
|---|---|
| Sources of truth: authority split, a single JSON Schema, no second database | NixOS modules, `internal/v2spec`, schema tests |
| Secrets: not in the Nix store, URLs, persistent JSON, or browser storage; `EnvironmentFile=` exceptions | Nix evaluation, Python, Cockpit; the Go side covers only CFG-01 (plain `http` readiness URL) |
| Secrets: per-boot Authentik key in `/run/nas-authentik` | `nas-bootstrap-runtime-select` (Nix/shell) |
| Locked boot: Caddy routing, forward-auth, static fallback, Authentik reduced mode | Caddy/Nix configuration, QEMU suite |
| Authorization: `nas_admin` membership, V2 capability routes, header stripping, Caddy admin socket, single hostname, Cockpit bridge routing, loopback guard, Podman network defaults | Authentik, `internal/v2spec`, `cmd/nas-v2` projections, Caddy, nftables, Nix. V2-07 proves the Cockpit admission predicate. |
| Storage: control-plane location, homes on ZFS, snapshot-before-restore, Restic scope, backup staging confinement | Nix, `internal/nasstate`, backup tooling |
| Mutable appliance state: rollback bundle creation, signed manifest planning, quiesce | `internal/nasstate` coordinator |
| Deployment boundaries; Tests | Nix, process |

## 2. Requirements

Each row names the protected boundary, the code, the property in Gobra terms, and what it trusts. Stub references use `pkg.Func` (§4). Assumptions `A-n` are listed in §4.3. Tiers are defined in §3. "Ghost" means spec-only state that is erased at compile time.

The tiers describe required coverage. Every package with a `gobra.json` (§3.1) is verified in CI, and every one of them is in `negative_packages` of `scripts/gobra-check.sh` with deliberate-violation controls (§8). A negative run fails when a verified file that states a postcondition has no control, so a postcondition cannot be weakened unnoticed; the controls cover the listed mutations, not every clause. Requirement rows with no control are listed in §8.11, each with its reason. Caller and runtime evidence that the register marks as open (§7.1) is not an accepted proof result.

### 2.1 Path authority: `syspath` (group G2)

| ID | Protects | Code | Property | Trusts | Tier |
|---|---|---|---|---|---|
| GOBRA-PATH-01 | a path has one spelling | `NewAbs`, `Abs.Dir`, `Abs.Join`, `Abs.Component` | `err == nil ==> res.String() == s && res.IsClean()`: rooted, no empty, `.` or `..` component, no trailing slash, no control character. Input is refused, never repaired. `Dir` and `Join` return clean paths | string lemmas (§3.1) | A |
| GOBRA-PATH-02 | single path component | `NewName` | `err == nil ==> res.IsValid()`: 1 to 255 bytes, not `.` or `..`, no `/` and no control character | none | A |
| GOBRA-PATH-03 | an `Abs` argv element cannot be read as an option | `NewAbs`, `Abs.ArgString` | a clean path starts with `/` | none | A |
| GOBRA-PATH-04 | unit and account names cannot be options | `NewUnit`, `NewTarget`, `NewAccount` | `err == nil` only for names in the documented alphabet and length that start with neither `-` nor `.`; `(err == nil) == AccountSpec(s)`; `(err == nil) == (UnitSpec(s) && s ends in one of the six unit suffixes)` for `NewUnit`; `NewTarget` also requires `.target` | `strings.HasSuffix` (bundled, pure) | A |
| GOBRA-PATH-06 | clean relative path | `NewRel` | `(err == nil) == RelSpec(s)`: nonempty, no leading, trailing or doubled `/`, no `.` or `..` component, no control character, so joining it below a directory never names that directory or anything outside it | none | A |
| GOBRA-PATH-05 | transaction disjointness | `Abs.Overlaps` | `pure`; symmetric; `a == b ==> Overlaps`; either side `"/"` `==> Overlaps` | `strings.HasPrefix` | A |

### 2.2 Secret values: `secret`, `lineio`, `hardening` (group G1)

| ID | Protects | Code | Property | Trusts | Tier |
|---|---|---|---|---|---|
| GOBRA-SEC-01 | secrets never formatted or serialised | `Secret.String/GoString/Format/MarshalJSON/MarshalText/LogValue`; `MarshalBinary`, `Unmarshal*`, `Gob*` | formatting methods return or write only bytes derived from `Redacted` (`res == Redacted`, `GoString` and JSON forms exact); refusal methods always return a non-nil error | `fmt.State.Write`, `slog.StringValue`, `errors.New` | A |
| GOBRA-SEC-02 | zeroisation | `FromBytes`, `Secret.bytes/Len/Empty/Destroy`, `TrimTrailingNewlines` | predicate `Mem()` over the shared `box`; `FromBytes` ensures every input byte is 0 and the new data equals `old(b)`; after `Destroy`, `Len() == 0` holds for every copy sharing the box; `TrimTrailingNewlines` result has no trailing `\n` and its input is destroyed | none (`clear` refactored, R2) | A |
| GOBRA-SEC-12 | secret child output leaves no copies | `Collector`; `cmdexec.OS.run` | output is read straight into one fixed 64 KiB buffer that never grows; longer output is an error; `Secret` returns exactly the bytes read; after `Wipe` every byte is 0 | `io.Reader`; `os/exec` copies through `ReadFrom` (`Write` refuses) | A |
| GOBRA-SEC-13 | secrets in HTTP requests and line pairs | `APIToken.SetHeader`, `Payload.Request`, `Secret.CutLine` | `CutLine` splits exactly at the first newline, loses no byte, and empties its input. Only a validated token reaches a header and only a `Payload` a body | `net/http` (opaque): a header value is a Go string that cannot be wiped, so callers disable dumps first (HARD-01) | A |
| GOBRA-SEC-14 | digests of validated values | `Argon2idPHC`, `Bcrypt`, `HexKey.Fingerprint` | `Argon2idPHC` and `Bcrypt` take only a validated `Atom` and, on success, return a digest held in a live `Secret`; `Fingerprint` is exactly 64 lowercase hex digits (sha256 of the hex key text, as `sha256sum` prints it). The salt comes from `rand.Read`, which fills it entirely | `argon2.IDKey`, `bcrypt.GenerateFromPassword`, `sha256.Sum256`, `hex.EncodeToString`, `rand.Read` | A |
| GOBRA-SEC-03 | no unvalidated KeePass value reaches an environment file | `NewHexKey`, `NewAtom`, `NewAPIToken`, `NewNtfyTopic`, `NewOpaque`, `AtomFromHex`, `isHex/atomByte/tokenByte/topicByte` | `err == nil ==>` length bounds and `forall i :: pred(b[i])` for the respective alphabet; lemma: hex alphabet ⊆ atom alphabet (justifies `AtomFromHex`) | none | A |
| GOBRA-SEC-04 | exact stdin and file payloads | `Join`, `Lit.appendTo`, `Lines`, `Exact` | `Join` output is the concatenation of each part's bytes; `Lines` emits each holder followed by exactly one `\n`; `Exact` adds nothing; `Payload` is constructed only here (unexported field) | none | A |
| GOBRA-SEC-05 | "one bounded nonempty line" | `ReadLine` | terminates (`decreases maxRunes*UTFMax - len(buf)`); `err == nil ==>` `0 < len <= maxRunes*UTFMax`, no `0x00`, no `\n`, non-continuation byte count `<= maxRunes`, `utf8.Valid`; reads stop at the first `\n`; every discarded buffer is zero on return | `io.ByteReader` (abstract), `utf8.Valid` | A |
| GOBRA-SEC-06 | KeePass password strength | `NewKeePassPassword`, `NewStrongKeePassPassword`, `RuneCount`, `HasControl` | `NewKeePassPassword`: `err == nil ==>` nonempty, `RuneCount <= 4096`, no `\n`/NUL, valid UTF-8. Strong: `err == nil ==> RuneCount >= 16` and, with `admin != nil`, the password differs from the administrator's, also under simple case folding. The six distinct characters are counted in a map and covered by `TestStrengthFloor` | `utf8.RuneCount/DecodeRune/Valid`, `bytes.EqualFold` | B |
| GOBRA-SEC-07 | secrets embedded in text | `Builder`, `JSONString`, `appendEscaped`, `LoginLine` | the output is exactly the literals plus the escaped secret: `"` and `\` are always preceded by `\`, and a secret with a control character or invalid UTF-8 is refused, so it can neither end a JSON string nor start a second `chpasswd` record. No secret is parsed from JSON | `utf8.Valid` | A |
| GOBRA-SEC-08 | journal verifier binding | `NewVerifier`, `Verifier.Matches`, `writeInputs`, `isLowerHex`, `verifierDigest` | the hashed bytes are exactly the algorithm name, the KeePass password and every (username, password) pair in order, each prefixed with its length; `NewVerifier` `err == nil ==> Algorithm == VerifierAlgorithm && len(Salt) == 32 && len(Digest) == 64`; `Matches` returns `(false, nil)` whenever `Algorithm` differs or `Salt` is not 32 lowercase hex characters; the digest comparison is `subtle.ConstantTimeCompare` | `hash.Hash`, `sha256.New`, `scrypt.Key`, `hex.EncodeToString/DecodeString`, `rand.Read`, `subtle.ConstantTimeCompare` | B |
| GOBRA-SEC-09 | secret sinks | `Payload.Feed`, `StdinPipe.Close`, `WriteNewPrivateFile`, `DiscloseToStdout` | `Feed` and `WriteNewPrivateFile` hand out only the held secret and return the permission they were given (the flags `O_WRONLY\|O_CREATE\|O_EXCL` and perm `0600` are literals covered by `TestWriteNewPrivateFileRefusesExistingAndEscapes`, not a postcondition); `DiscloseToStdout` writes only `prefix+secret+suffix` to `os.Stdout` and zeroes its buffer before returning | `os.File.Write/Close`, `os.Root.OpenFile`, `os.Stdout` | A |
| GOBRA-SEC-10 | staged ZFS key provenance | `ReadStagedZFSKey`, `ReadHexZFSKey` | the file is opened once with `O_NOFOLLOW`; `err == nil ==>` the `Fstat` of that same fd has `Mode == S_IFREG\|0400`, `Uid == 0`, `Gid == 0`; result is exactly 64 hex digits; read buffer zeroed | `unix.Open/Fstat`, `os.NewFile`, `io.ReadFull` | A |
| GOBRA-SEC-11 | private file installation | `InstallPrivateFile`, `installPrivateReader`, `PublishRecoveryKey` | `from` must satisfy `filepath.IsLocal` and is opened relative to a pinned parent fd with `O_NOFOLLOW`; non-regular input is rejected; on every error path the created name is removed (deferred closure refactored, R4); success implies `Chown`, then `Chmod(0400)`, then `Close`, then (`replace`) `Rename`; `PublishRecoveryKey` requires a plain filename and refuses a staging dir whose mode is not `0700` or whose owner differs from `uid` | `os.Root.*`, `unix.Openat/Fstat/Renameat`, `rand.Text`, `filepath.IsLocal/Base/Dir`; A-6, A-7 | B |
| GOBRA-LINE-01 | no stdin over-read | `Stdin.ReadByte` | on return `s.one[0] == 0`; a successful call consumed exactly one byte | `os.File.Read` (`0 <= n <= len(p)`) | A |
| GOBRA-LINE-02 | trailing input rejected | `Stdin.ExpectEOF` | returns `nil` iff `ReadByte` returned `io.EOF` | `errors.Is`, `io.EOF` | A |
| GOBRA-LINE-03 | bounded non-secret line | `Stdin.PlainLine` | terminates within 1025 reads; `err == nil ==> 1 <= len <= 1024`, no byte `< 0x20` or `0x7f`, `utf8.Valid` | `utf8.Valid` | A |
| GOBRA-LINE-04 | echo restored | `Stdin.Prompt`, `Stdin.IsTerminal` | when `IoctlSetTermios` succeeded, the original termios is restored on every return path (deferred call, R4); the line read is never written to any stream | `unix.IoctlGetTermios/IoctlSetTermios`, `io.WriteString` | A |
| GOBRA-HARD-01 | core dumps disabled | `DisableDumps` | `err == nil ==>` `Setrlimit(RLIMIT_CORE, &Rlimit{0, 0})` and `Prctl(PR_SET_DUMPABLE, 0, …)` both returned nil | `unix.Setrlimit/Prctl`, `errors.Join` | A |
| GOBRA-HARD-02 | dumps disabled **before** secret input | `DisableDumps`; `lineio.Stdin.Line/Prompt`; mains of `nas-secrets`, `nas-keepass-setup`, `nas-zfs`, `nas-setup-storage`, `nas-unlock-api`; `nas-cockpit-api` `parseFirstStart` | abstract ghost predicate `hardening.DumpsDisabled()` produced only by `DisableDumps` on success. `Line` and `Prompt` require `acc(DumpsDisabled(), _)`, so every caller chain must obtain it first (carried in an `App`/`Stdin` invariant or a ghost parameter) | none beyond HARD-01 | B |

### 2.3 Command construction: `cmdexec`, `keepass`, `config` (group G2)

| ID | Protects | Code | Property | Trusts | Tier |
|---|---|---|---|---|---|
| GOBRA-EXEC-01 | argv shape | `New`, `Root`, `Command.Argv`, `Privileged.Argv`, builder methods | `len(Argv()) == 1 + len(c.args)`, `Argv()[0] == string(c.prog)`, `Argv()[i+1] == c.args[i].ArgString()`; builder methods change only their own field | `Arg` interface spec (no precondition) | A |
| GOBRA-EXEC-02 | no stdin to root commands | `OS.RunRoot`, `OS.run` | `RunRoot` passes `stdin == nil`; `run` with `stdin == nil` attaches no pipe (the `cmd.Stdin` assignment is unreachable) | stub `exec.Cmd` fields | A |
| GOBRA-EXEC-03 | sudo never consumes a payload | `OS.run`, `RunRoot`, `InstallSecret`, `PublishZFSRecoveryKey` | `run` requires `stdin != nil && argv[0] == "sudo" ==> argv[1] == "-n"`, which is discharged at every call inside `cmdexec`. Out of scope: a caller that builds `New(Sudo, …).WithStdin(…)` itself, currently none. `nas-unlock-api`'s `NAS_SECRETS_BIN` is trusted unit configuration (A-5) | none | A |
| GOBRA-EXEC-04 | non-interference: secrets never reach argv | `Word/Mode/Int/Program.ArgString`, `New`, `Root`, `WithStdin`, `Argv` | **Proven** (`--hyperMode extended`, `internal/cmdexec/gobra.json`). `Argv` requires `low(c.Prog())`, `low(c.NArgs())` and `low(c.ArgAt(i).ArgValue())` for every `i`, and ensures `low(len(res))` and `low(res[i])` for every `i`; `Privileged.Argv` carries the same contract. The constructors and builders carry none: their `ArgAt(i) ===` equalities already transfer it. `c.stdin` is never constrained, so the payload stays high. `low(res[i])` follows from the existing `Arg.ArgString` contract (`res == ArgValue()`) and `low(ArgValue())`. `low` appears only in contracts of plain functions and methods: in a predicate, a body-carrying pure function or an interface method spec (including `Arg` and `Runner` and their implementations) it makes every non-hyper importer fail with a consistency error, so `OS.Run/RunSecret/RunRoot` obtain the lowness of their command from the ghost assumption `publicCommand`/`publicPrivileged` (A-11) | A-4, A-5, A-9, A-11 | B |
| GOBRA-EXEC-05 | outcome mapping, no secret stdout leak | `OS.run` result handling, `Result.OK`, `stream` | `secretOut ==> res.Stdout == nil`, and the capture buffer is zeroed after `FromBytes`; exit code `< 0` maps to `128 + signal`; start failure gives `Code == 127` wrapping `ErrStart`; context error is returned when `ctx.Err() != nil`. Process start, wait, the pipe-feeding goroutine and group kill live in one trusted wrapper (`spawnAndWait`) | `exec.ExitError.ExitCode` (doc: -1 if signalled); trusted wrapper | B |
| GOBRA-KP-01 | closed entry set | `Entry.Key` | requires `0 <= e && e <= VaultwardenAdmin`, which makes the `panic` unreachable; ensures one of the 13 fixed titles; lemma: titles are pairwise distinct and contain no `/` | none | A |
| GOBRA-KP-02 | no entry access on a locked DB | `Database.Unlock`, `Session` | `err == nil ==> res != nil && res.db == d` and the `db-info` result was `OK()` (ghost); `Session` has only unexported fields | `cmdexec.Runner.Run` interface spec | A |
| GOBRA-KP-03 | password only via stdin | `Database.base`, `Session.cli/path`, every `Session` method | **Proven** (`--hyperMode extended`, `internal/keepass/gobra.json`). `Unlock` and every `Session` method require a `low` database path, group, key-file presence and path, and a `low` entry; every argv built by `base`/`cli` is `low` (`cli` ensures `low(res.Prog())`, `low(res.NArgs())` and `low` arguments) and is handed to the runner only through `runLow`/`runSecretLow`, whose precondition is that lowness, while `s.pw` and stored values stay high. The password reaches commands only through `WithStdin(secret.Lines(…))`. Entry addresses are passed as `entryPath.word()` (same string as `ArgString`), because a composite `Arg` cannot prove `low` of its parts from `low` of its rendering. `Get` no longer returns inside the branch on secret emptiness and `Has` no longer returns inside the listing loop (both behaviour-preserving) | EXEC-04; A-4, A-5, A-9, A-10 | B |
| GOBRA-KP-04 | entry addressing | `NewGroup`, `entryPath.ArgString` | result is `group + "/" + key`; the group contains no `/` and is not `.` or `..` (PATH-02), so the address names exactly one entry inside the managed group | PATH-02 | A |
| GOBRA-KP-05 | fail-closed reads and removal | `Session.Get/GetOptional/Has/Remove/Store` | `Get` `err == nil ==> !value.Empty()`, and the captured value is destroyed on failure; `Has` matches whole lines only; `Remove` on an absent entry runs no `rm`; `Store` selects `edit` iff `Has` returned true | `bytes.Split` | A |
| GOBRA-CFG-01 | validated non-secret settings | `config.Parse`, `newEmail` | `err == nil ==>` `res != nil`; every `syspath.Abs` field is non-zero; `KeyFile == nil \|\| !KeyFile.IsZero()`; `ProtectedTarget` came from `NewTarget`; `AuthentikReadyURL.Scheme == "http" && Host != "" && User == nil`; the bootstrap email has no space, control character, quote or backslash, so it cannot leave its quotes in the environment file. The `abs` closure is refactored (R4). JSON decoding is opaque, so properties hold for any decoded value | `json.Decoder` (opaque), `url.Parse` (opaque) | A |

### 2.4 Filesystem authority and transactions: `hostfs`, `txn`, `stateio`, `v2apply` (group G3)

| ID | Protects | Code | Property | Trusts | Tier |
|---|---|---|---|---|---|
| GOBRA-FS-01 | descriptor walk without symlink traversal | `openDir`, `openParent`, `CheckDir` | rejects `IsZero`; starts at `Open("/", directoryFlags)` and opens each component of the clean path with `Openat(fd, part, directoryFlags)`, where `directoryFlags` includes `O_NOFOLLOW\|O_DIRECTORY`; each `part` contains no `/`. Fd hygiene: linear predicate `unix.Fd(fd)` from `Open/Openat`, consumed by `Close`; on success exactly one `Fd` is returned, on error none is held | `unix.Open/Openat/Close/Mkdirat`, `strings.Split/TrimPrefix` | A |
| GOBRA-FS-02 | final-component operations stay relative to the pinned parent | `Mkdir`, `MkdirExisting`, `Lstat`, `Unlink`, `ReplaceSymlink`, `RestoreFileMetadata`, `OpenRoot`, `RemoveAll` | root and zero paths are rejected; every syscall on the last component uses the parent fd and `p.Base()`; `RestoreFileMetadata` calls `Fchown/Fchmod` only on an fd opened with `O_NOFOLLOW` whose `Fstat` is `S_IFREG`; `ReplaceSymlink` uses a temp name without `/` | `unix.*at`, `rand.Text` (base32 alphabet), `os.OpenRoot`; A-6, A-7 | A |
| GOBRA-FS-03 | swap never replaces | `MoveNoReplace`, `move` | calls `Renameat2(…, RENAME_NOREPLACE)`; with `diagnostics == nil` the `Linkat/Unlinkat` fallback is unreachable | `unix.Renameat2` | A |
| GOBRA-FS-04 | KDBX move-aside | `MoveDatabase`, `move`, `linkThenUnlink` | source must `Fstatat` as `S_IFREG`, else `EINVAL`; the fallback runs only on `EINVAL`/`ENOSYS`; `Unlinkat(old)` is reached only after `Linkat` succeeded and `(Dev, Ino)` are equal across `before`, `after` and `saved` | `unix.Fstatat/Linkat/Unlinkat`, `errors.Is` | A |
| GOBRA-TXN-01 | plan validity | `NewPlan` | `err == nil ==>` root, stage and previous are non-zero, not `/`, and pairwise `!Overlaps`; with `dir != nil`: `!dir.IsRoot() && !root.Overlaps(*dir) && stage.Dir() == *dir && previous.Dir() == *dir` | PATH-01, PATH-05 | A |
| GOBRA-TXN-02 | single-use typestate | `Begin`, `Staged.Swap/Abort`, `Swapped.Commit/Abort`, `Committed` | each `*Staged`/`*Swapped` carries a predicate token consumed by `Swap`, `Abort` and `Commit`, so every `panic` in `txn` is unreachable for verified callers; `Committed` is constructed only by `Commit` | none | A |
| GOBRA-TXN-03 | stop before swap | `Staged.Swap`, `core.stopTarget`, `core.observe` | the phase advances monotonically from Initialized to NewInstalled; all pre-checks precede `c.swap = true`; no `FS.Move` happens before `stopTarget` returned nil; live→previous precedes stage→root; success `==> phase == PhaseNewInstalled && newIn` | `FS`/`Systemd` interface specs | A |
| GOBRA-TXN-04 | rollback preserves material | `core.rollback` | after `commit`: returns false and calls no `FS` mutator. With `swap && (prior == priorUnknown \|\| stop unconfirmed)`, no `RemoveAll`, `Move` or `Start`. `Start` only if `prior == priorActive && !failed` and the restored `ready` is a regular file and not a symlink. Stage and dir are removed only after a successful restore | interface specs | A |
| GOBRA-TXN-05 | exit 125 semantics | `core.abort`, `RolledBack` | `!res.Complete ==> res.Status == 125`; `primary == 0 ==> res.Status == 125`; `res.Complete && primary != 0 ==> res.Status == primary` | none | A |
| GOBRA-TXN-06 | commit authority | `Swapped.Commit` | requires `phase == PhaseNewInstalled && newIn && !commit` (the panic is unreachable); afterwards `commit` holds, so rollback is impossible; a cleanup failure gives `PhaseCommitCleanupFailed` and still returns the evidence | none | A |
| GOBRA-TXN-07 | stable target observation | `core.observe` | returns Active, Inactive or Failed only when the parsed `LoadState == "loaded"` and `Job == ""`; otherwise an error (`SplitSeq` replaced by `Split`, R3) | `strings.Split/HasPrefix/TrimPrefix` | A |
| GOBRA-TXN-08 | privileged FS/systemd argv | `PrivilegedFS.*`, `PrivilegedSystemd.*`, `runRoot`, `parseConsistsOf` | argv is exactly `mv -T --no-copy --update=none-fail -- src dst`, `rm -rf -- p`, `test {-d\|-f\|-L\|-e} p`, `realpath -e -- p`, `systemctl {show …\|stop\|start} target`; a nonzero exit becomes `*StepError` with that code; `Members` decodes the unit list through `parseConsistsOf`, which returns no member when any entry is invalid | EXEC-01; the semantics of GNU coreutils are C-07 | A |
| GOBRA-STATE-01 | archive verification order | `nasstate.openBundle`, `extractVerified` | a `VerifiedBundle` has unexported fields and only `openBundle` builds one, after the signature and the manifest rules passed; `extractVerified` takes nothing else | the Go type checker (C-15), not Gobra; `nasstate` is not a Gobra job | B |
| GOBRA-STATE-02 | retired state helper process | — | Retired: in-process state I/O removed the coordinator PID and parent-death signal boundary. | — | — |
| GOBRA-STATE-03 | bundle signature | `decodeKey`, `readKey`, `verifySignature`, `sign` | `decodeKey` `err == nil ==> 64 <= len(trimmed) <= 256` and the key is not all zero; `verifySignature` returns nil only if `hmac.Equal` returned true; a hex decode error fails closed. Signing reads the key through the same `readKey` | `hmac.Equal`, `hex.DecodeString`, `bytes.TrimSpace/Trim` | A |
| GOBRA-STATE-04 | extraction member names | `staterule.ValidMemberName`, `stateio.Extraction.Member` | `ValidMemberName` true `==> syspath.RelSpec(name) && len(name) <= 4096` (PATH-06); components over 255 bytes and invalid UTF-8 are also refused. `Member` returns nil only for such a name, `size >= 0`, `size == 0` for a directory, and a name not written before (`!old(e.Seen(name))`); every path is created through the extraction's `os.Root` with `O_EXCL\|O_NOFOLLOW`. `decodeFrame` (the Python coordinator's JSON frames) is a trusted wrapper that promises nothing about the fields | `utf8.ValidString`; A-6 | A |
| GOBRA-STATE-05 | restore mode policy | `policyFor`, `capturePolicies` | `capturePolicies` yields a usable policy map only after the tree listing succeeded (the error path never reaches the loop over its items). `Sensitive ==>` directory mode ⊆ `0750` and file mode ⊆ `0640`; new entries inherit the nearest ancestor policy with mode `&0775\|0700` (dir) or `&0664\|0600` (file); partial correctness only (no `decreases`) | `path.Dir`, `fs.FileMode.Perm/IsDir` | A |
| GOBRA-STATE-06 | authority replacement | `replaceAuthority`, `removeAuthority`, `copyRegular`, `openRegular` | symlink and non-regular, non-directory destinations are refused; the previous entry is renamed to a backup before install and renamed back when install fails; every access goes through an `os.Root`; `openRegular` returns only regular files opened with `O_NOFOLLOW`. `authorityTree` (WalkDir callback) is a trusted wrapper | `os.Root.*`; A-6 | B |
| GOBRA-STATE-07 | bundle limits | `staterule.StreamLimit`, `Admit`, `RestoreSpace`, `Blocks`; `nasstate.ConfigFromEnv` | `Admit` adds a size only when `0 <= size <= limit-total`, so the running total never passes the limit or wraps; `StreamLimit`, `RestoreSpace` and `Blocks` stay within int64 for every configured limit (range proofs, C-16), and `RestoreSpace` saturates for an oversized bundle file; `ConfigFromEnv` refuses a limit outside the proven range instead of clamping it. Rollback retention uses SET-03 | the range checks in `ConfigFromEnv` are Go code outside Gobra | A |
| GOBRA-STATE-08 | identifiers in a bundle | `staterule.LowerHex`, `ValidAuthorityName`; `nasstate.NewUnitName`, `validAccount` | digests, signatures, epochs and restore IDs are exactly n lowercase hex digits; an authority name is `[a-z][a-z0-9-]{0,63}`, one member name below the payload root; unit and owner names are `syspath.Unit` and `syspath.Account` (PATH-04), including the owner units read from the effective configuration | PATH-04 | A |
| GOBRA-STATE-09 | archive member admission | `restorerule.Member`, `MemberKey`; `nasstate.archiveGuard.check` | `res == MemberSpec(...)`: a member is admitted only when the count, metadata and size limits hold, its name is a valid member name (STATE-04) not seen before, its type flag is a regular file or a directory (symlink, hard link, device, FIFO, GNU sparse, extended header and every other flag are refused) and it carries no `GNU.sparse.` record; the first failing condition names the verdict. Admission adds exactly `size` to the running total, which stays within the limit. A directory name loses one trailing slash, nothing else is normalised, so `a/` as directory and `a` as file are one name | the `seen` map lookup, `paxMetadataSize` and `hasSparseRecord` are unverified Go; `stateio.Extraction.Member` checks duplicates again (STATE-04) | A |
| GOBRA-STATE-10 | authority resolution | `restorerule.Unique`, `Resolve`; `nasstate.authorityIndex.lookup` | `Resolve` returns the first position holding the name and refuses an unknown name; no default authority exists. With `UniqueSpec` (checked by `Unique` when the index is built) the position is the only one holding the name, so a member never maps to two authorities and the restore destination is that authority's registry `Source` | `Authorities()` builds the registry; `stateio.ReplaceAuthority` writes below that source (STATE-06, B) | A |
| GOBRA-STATE-11 | payload and manifest coverage | `restorerule.SameSet`, `TopLevel`; `nasstate.checkStagingLayout` | `SameSet` is true exactly when the payload directory and the captured manifest entries have the same length and each name of one is in the other, so no undeclared and no missing authority; `TopLevel` accepts exactly `manifest.json` and `payload` | `os.ReadDir` supplies the names | A |
| GOBRA-STATE-12 | payload integrity | `restorerule.FirstFailure`; `nasstate.extractVerified` | `FirstFailure == -1` only when every captured payload exists and its digest equals the manifest digest; otherwise it names the first member that does not, and `extractVerified` returns no `Staging` | `stateio.DigestPath` computes the digests; the post-apply comparison in `verifyRestoredState` is unverified Go | A |
| GOBRA-STATE-13 | bundle gate and rollback retention | `restorerule.SupportedFormat`, `CompatibleVersion`, `Prune`; `nasstate.checkManifest`, `pruneRollbacks` | the schema and registry versions must equal the ones this code writes (no older or newer format); a producer is compatible only with the same `digits.digits.` prefix as the appliance, or when the appliance version is `unknown`; `Prune` never removes a pinned rollback bundle and keeps an unpinned one that is within the retention count and age | `setuprule.Expired` supplies the age verdict; no further downgrade rule exists | A |
| GOBRA-BKP-01 | repository location | `backuprule.Under`, `OnPool`, `LocalLocation` | `Under` and `OnPool` compare whole components; a lexical or resolved path below the pool mount, or a ZFS mount from the pool, is always `SamePool`; an uncontained path is `Unverified` | `backupstatus` supplies `path.Clean`ed paths, the symlink resolution and the mount table | A |
| GOBRA-BKP-02 | mount table decoding | `backuprule.UnescapeMountField` | decodes only `\ooo` up to `\377` to one byte, never reads past the field, and never grows it | proc(5) escape rules | A |
| GOBRA-BKP-03 | independence and readiness | `backuprule.Independent`, `Ready` | only `Network` and `OffPool` count as an independent copy; readiness additionally accepts `SystemDisk` and refuses every other location | none | A |
| GOBRA-FW-01 | management plane | `firewallrule.Management`, `ClaimsManagement`, `ManagementPorts` | the management set is exactly 22, 80 and 443 over TCP and 443 and 5353 over UDP (`ManagementSpec`); `ClaimsManagement` is true exactly when an inclusive range contains one of them; `ManagementPorts` lists the five in canonical order | `tests/test_firewall_management_contract.py` ties the set to the Nix zone's `ownedServices`/`ownedPorts` and firewalld's built-in service ports | A |
| GOBRA-FW-02 | port syntax | `firewallrule.ParsePort` | an accepted port is canonical decimal `N` or `N-M` with both ends in 1..65535, `N <= M`, and the protocol `tcp` or `udp` | none | A |
| GOBRA-FW-03 | applied manifest | `firewallrule.AdmitAdmin`, `AdmitOther`; `nas-v2` `admitFirewall`, `reconcileFirewall` | the management policy continues at priority -300 from exactly the configured LAN zone (`--lan-zone`, never `HOST`) to `HOST`, accepts exactly `ManagementPorts`, forwards nothing and carries no rich rule; every other policy has a greater priority, forwards no management port, and reaches `HOST` from a non-V2 zone only through that LAN zone. `reconcileFirewall` refuses a manifest without exactly one such management policy before any `firewall-cmd` call | `admitFirewall` and the projection are unverified `nas-v2` code; `TestApplyFirewalldProjectionKeepsRemoteAdminAheadOfHostListeners`, `firewall_admission_test.go` and `test_v2_firewalld_stateless` cover them | A |
| GOBRA-FW-04 | listener reservation | `v2spec.registerListener`, `validateServicePolicy`; `nas-v2` `networkListener.port`, `firewallListeners` | a declared listener whose exposed port or range claims a management port, or whose host-network `targetPort` does, is refused at validation (`listener-reserved`) and again at projection; `allowedHostPorts` naming SSH or mDNS is refused (`network-policy`) | the callers are unverified; Go tests cover them | B |
| GOBRA-FW-05 | host reach | `firewallrule.ClaimsSensitive`, `AdmitOther`; `nas-v2` `firewallObject.toHost` | `ClaimsSensitive` is true exactly when an inclusive range contains 22/tcp or 5353/udp (`SensitiveSpec`); a non-management policy with egress `HOST` opens no management port from the LAN zone and neither SSH nor mDNS from a V2 zone, counting plain ports, forward targets and rich-rule ports, with a portless rich rule counted as 1-65535 (`hostSafe`) | `nas-v2` collects `toHost` without proof; `firewall_admission_test.go` covers each source | A |
| GOBRA-RT-01 | route auth mode | `routerule.ParseAuth`, `Admit`; `nas-v2` `writeRoute` | a route's auth mode is accepted exactly when it is `identity`, `public` or `upstream`, and `Admit` yields `FaultAuthMode` for every other string | none | A |
| GOBRA-RT-02 | directive order | `routerule.At`, `Len`, `planFacts`; `nas-v2` `writeRoute` | for every route shape the plan starts with `StripIdentity` and ends with `Proxy`, which occurs exactly once; `StripIdentity` occurs only first and, on identity routes, once more directly after the header gates; `ForwardAuth`, `DenyWithoutIdentity`, `DenyWithoutCapability` and `SetRemoteHeaders` occur only on identity routes, once each, in that order, all before `Proxy`. `At` equals the ghost `atSpec`, so the renderer cannot reorder or drop a directive | the renderer is unverified `nas-v2` code that emits one block per step; `TestRouteProjections` and the byte comparison in `test_v2_caddy*.py` cover its output | A |
| GOBRA-RT-03 | static and trusted request headers | `routerule.Admit`, `FindFold`, `FindExact` | a route is admitted only when every static request header is nonempty, does not start with `+`, `-` or `?`, and equals no registry entry ignoring ASCII case, and when `trustedIdentityHeaders` is empty or the route authenticates with identity and every entry is a registry entry (exact match) | `caddyHeaderName` (the caller's regexp) already limits names to ASCII tokens, so ASCII case folding is the HTTP semantics | A |
| GOBRA-RT-04 | on-demand authentication | `routerule.Admit` | an on-demand (socket-activated) route is never admitted with `upstream` authentication, so authorization always happens before native activation | none | A |
| GOBRA-RT-05 | capability gate | `routerule.OwnCapability`, `ValidID`, `NoPipe`, `GroupsGrant`, `AdminGroupOK`; `nas-v2` `caddyGroupsPattern`, `runCaddyProject` | the capability is `application.<service>.<id>` of this very service with both identifiers in `^[a-z][a-z0-9-]{0,63}$` and no `\|` anywhere; `GroupsGrant` is true exactly when one whole `\|`-separated entry equals the capability or the administrator group; the administrator group is nonempty and contains no `\|`, otherwise `caddy-project` exits 2 | `strings.Split`; the Caddy `header_regexp` itself is emitted by the unverified `caddyGroupsPattern`, which `TestCaddyGroupsPatternAgreesWithTheVerifiedGrant` compares with `GroupsGrant` over an exhaustive token set | A |
| GOBRA-RT-06 | identity header registry | `routerule.Covers`, `RequiredHeaders`; `nas-v2` `runCaddyProject` | `caddy-project` refuses a registry that omits any of the ten `Remote-*` and `X-Authentik-*` headers an identity route writes or copies, because public and upstream routes strip only registry entries | `TestCaddyRoutesWriteOnlyRegisteredIdentityHeaders` ties `RequiredHeaders` to the emitted directives | A |
| GOBRA-V2-01 | projection plan validity | `entriesFor` | rejects an empty path, a mode with non-permission bits, a duplicate `filepath.Clean` destination, and `Unpublished` together with removals; removals that are already files are not duplicated | `filepath.Clean`, `fs.FileMode.Perm` | A |
| GOBRA-V2-02 | apply/verify/rollback | `run`, `rollback`, `restore`, `cleanup` | `err == nil ==>` every entry passed `verify` and every applied directory was synced (ghost per-entry flags); on error with `!Unpublished`, the applied entries are restored in reverse order; `cleanup` always runs. The `check` callback uses a closure spec, otherwise a trusted wrapper | `os.*`; closure spec | B |
| GOBRA-V2-03 | unpublished generations never overwrite | `entry.stage`, `entry.apply` | `unpublished ==>` an existing destination is rejected during staging, and `apply` uses `os.Link` and never `os.Rename` | `os.Link/Rename/Remove/Lstat` | A |
| GOBRA-V2-04 | storage preparation | `PrepareStorage`, `prepareStorageDir` | when `Geteuid() == 0`, any per-directory failure is returned; mode `0750`; owner `0:gid(nas-operations)` | `os.MkdirAll/Chmod/Chown`, `user.LookupGroup` | A |
| GOBRA-V2-05 | Desired-state snapshot comparison | `v2request.MatchesDesiredSnapshot`, called from the pre-selection check in `cmd/nas-v2` | accepts exactly equal digests with a nonempty compiled digest | no stub for the comparison. The caller computes digests, reads the authority and holds the lock. | A |
| GOBRA-V2-06 | YAML traversal budget | `v2request.ReserveNode` | is total: it admits a node precisely when the depth is within the limit and the budget is positive (a budget of zero or less is exhausted), then subtracts one node. Parser tests exercise that the traversal applies it before alias expansion. | none | A |
| GOBRA-V2-07 | Cockpit route authorization | `v2request.CockpitRoute.Allowed` | only the Cockpit service, a single appliance path exactly equal to `/cockpit`, and the identity admin capability pass the gate. Tests cover socket aliases and normalized path inputs. | none for the gate | A |
| GOBRA-V2-08 | Firewalld ownership | `v2request.OwnsFirewallObject` | accepted names have the `nv2` prefix, one permitted object identifier, and twelve lowercase hexadecimal characters. Installed command tests exercise the guard on object creation and removal. | none | A |
| GOBRA-V2-09 | Authentik blueprint ownership | `v2request.OwnsBlueprintApplication` | accepted application slugs have a bounded length, a `v2-` prefix, and a lowercase ASCII identifier suffix. | none | A |
| GOBRA-V2-10 | Directive values | `v2request.SafeDirectiveValue` | `safe` exactly when no byte is NUL, LF or CR: Caddy directive values and source watch paths cannot carry a second directive line. | none | A |
| GOBRA-V2-11 | Session instance names | `v2request.ValidSessionInstance` | accepted instances are bounded ASCII labels that cannot introduce path separators, systemd specifiers, or options. | none | A |
| GOBRA-V2-12 | Unpublished install selection | `v2request.SelectInstallOperation` | unpublished work selects link creation only and rejects removals. | none | A |
| GOBRA-V2-13 | systemctl unit arguments | `v2request.SafeSystemdUnitToken` | accepted names contain only unit-name characters and cannot begin with a hyphen. | none | A |
| GOBRA-V2-14 | Rollback claim | `v2request.ClaimRollback`, `v2request.RollbackExecutionAllowed` | `claimed == (recordExists ? armed && commandMatches : fromRecoveryHook)`: a present record permits a claim only while armed and when the caller supplies a successful command match. An absent record permits an initial claim only when the caller is the failure hook (`nas-v2 guard fired --recovery-hook`); a stale timer firing after collection claims nothing. Execution requires both a claim and reported persistence. | Caller checks exact command binding and passes `fromRecoveryHook` only for the `--recovery-hook` entry point. Locking and durable I/O remain caller obligations. | A |
| GOBRA-V2-15 | Caddy header values | `v2request.SafeHeaderValue`, called from `cmd/nas-v2` `caddy.go` | accepted values contain no NUL, LF or CR, and every `{` begins `RequestPlaceholder` (`{http.request.`), so no other placeholder namespace (`{env.*}`, `{file.*}`) can copy a server secret into an upstream header | none | A |

### 2.5 Unlock API, Cockpit dispatcher and setup (group G5)

| ID | Protects | Code | Property | Trusts | Tier |
|---|---|---|---|---|---|
| GOBRA-UNL-01 | `nas_admin` re-check | `authorize`, `AdminSession` | returns a session only if `sameOrigin == nil`, exactly one non-empty `Remote-User`, and exactly one `Remote-Groups` for which `GroupsIncludeAdmin` holds; `AdminSession` is built only here | `http.Header.Values` | B |
| GOBRA-UNL-02 | same-origin | `sameOrigin` | nil `==>` exactly one `Origin` header, `r.Host != ""`, and the origin is exactly `"https://"+r.Host` | `http.Header.Values` | B |
| GOBRA-UNL-03 | exact group match | `GroupsIncludeAdmin` | true exactly when one item of the header split on `\|` is `nas_admin`, with no trimming, case folding or other separator | `strings.Split` stub | B |
| GOBRA-UNL-04 | bounded body | `readUnlockRequest` | accepts only `application/octet-stream` and `0 < ContentLength <= MaxBodyBytes`, checked before anything is allocated or read (a chunked body has a negative length); reads exactly that many bytes; the buffer is zeroed on every return | `io.ReadFull`, `http.Header.Get` | B |
| GOBRA-UNL-05 | password body contract | `parseUnlockBody` | the body is the password itself, so there is no parser. `err == nil ==>` nonempty, `RuneCount <= 4096`, `!HasControl()`, valid UTF-8; the body is zeroed on every return | SEC-06 | A |
| GOBRA-UNL-06 | handler ordering | `Server.activate`, `Server.ServeHTTP` | `readUnlockRequest` takes a ghost `AdminSession` parameter, so the body is read only after authorization. `Activate` runs only if `SetupComplete && Locked` and a slot was acquired; the slot is released exactly once (token); the password is destroyed on every path | UNL-07 | A |
| GOBRA-UNL-07 | single flight and backoff | `Throttle.Acquire/Release/RetryAfter/Busy`, `Slot` | mutex invariant over the fields, including `0 <= failures <= 7`; `Acquire` fails while `running` (409) or before the deadline (429); `Release` consumes the slot token, so double release is unreachable; after `k` failures `delay == min(5s<<(k-1), 300s)`; success resets; the reported wait is always in `[0, 300]` seconds, whatever the clock does. Callers pass the time in | bundled `sync` | B |
| GOBRA-UNL-08 | status mapping | `Outcome.status`, `Result.message` | total over the 4 constants (panic unreachable): 200, 401, 500, 504 | `http.Status*` constants | A |
| GOBRA-UNL-09 | activation call | `Host.Activate` | the password reaches the child only through `WithStdin(secret.Lines(pw))`; a deadline gives `TimedOut`; exit status 75 (`keepass.ExitWrongPassword`), not any output text, gives `WrongPassword`; at most 20 log lines of at most 500 bytes each (crash-free slicing) | EXEC-01, `bytes.*` | A |
| GOBRA-UNL-10 | peer admission | `PeerListener.Accept`, `connectionCount` | a returned connection had `peerUID` ok with the uid in `Allowed` and took one of `MaxConnections` places; otherwise it was closed and not returned. The count stays in `[0, MaxConnections]` under its mutex, and a connection gives its place back only on its first `Close` | `peerUID` (`SO_PEERCRED`) is a trusted wrapper | B |
| GOBRA-UNL-11 | service start-up | `cmd/nas-unlock-api` `run`, `policy.go` | before `net.Listen`: flags parsed, no positional args, the socket passes `NewAbs`, `requireRoot` (euid 0) succeeded; `allowedUIDs` ⊆ {0, the uid of `NAS_CADDY_USER`}; socket mode `0660`. The job uses `only_files_with_header` to exclude `policy_blackbox.go` (§5.3) | `os.*`, `user.Lookup`; signal goroutine trusted | B |
| GOBRA-CKP-01 | fixed action allow-list | `cli` | `uid != 0 ==> 1` before any parse or run (help excepted); unknown action gives 2; `run` is invoked only with a name from `actions` and positional args validated by `actionArgs` | map pkg invariant; closure spec for `parse`, else a trusted wrapper | B |
| GOBRA-CKP-02 | argument validation | `actionArgs` | for non-`serve` actions, no `-`-prefixed arg except `-` and the first `--`; arity equals the declared arity; `managed-service` mode ∈ {off, on-demand, always}; `serve` accepts only `--socket-path` | `strings.Cut/HasPrefix`, `slices.Index/Clone` | A |
| GOBRA-CKP-03 | typed payloads | `parseOperation`, `parseReconcile`, `parseFirstStart`, `requiredString` | operation allow-lists are exactly {status, diff, log} and {preview, sync, apply}; `parseFirstStart` calls `DisableDumps` before `readObject` (HARD-02); password `<= 4096` runes with no NUL, CR or LF; `planDigest` is 64 characters of `[0-9a-f]`; devices: `<= 256` items, unique, nonempty, `<= 256` runes, no NUL; flags are exactly `true`/`false` | `json.*` (opaque), `utf8.RuneCountInString` | A |
| GOBRA-CKP-04 | JSON size and surrogates | `readObject`, `validSurrogates` | input `<= 128 KiB`; `validSurrogates` is crash-free | `regexp.FindAllIndex`; A-3 | B |
| GOBRA-CKP-05 | native worker dispatch | `runWorker`, `execute` | the accepted action and payload select the corresponding native handler. Each handler receives validated worker types before effects occur. | validation constructors; in-process worker currently trusted | B |
| GOBRA-SKP-01 | never replace a key-holding KDBX | `Database.VerifyOrCreate` (pure decision function extracted, R6) | VerifyOnly `==>` no `create` and no `MoveDatabase`; `exists && dataset.holdsKey() ==>` no `create` and no `MoveDatabase`; `DatasetUnknown.holdsKey()`; `create` only with `StrongKeePassPassword` and, if `exists`, only after `MoveDatabase` returned nil; `Created ==>` the post-create `Lstat` is regular and `opens` succeeded | FS-04, SEC-06, `hostfs.Lstat` spec | A |
| GOBRA-SKP-02 | noninteractive escalation | `Database.root`, `asOwner`, `prepareParent` | with `Escalate`, `sudo -n -v` succeeded before `RunRoot`; `asOwner` is refused unless the current user is the owner or euid is 0; argv is `runuser -u owner -- env --chdir=H HOME=H PATH=P keepassxc-cli …` | `user.Current/Lookup`; `Now` goes through a trusted `clock()` wrapper | A |
| GOBRA-SKP-03 | setup CLI | `cmd/nas-keepass-setup` `run`, `readAccounts`, `verifier`, `database` | dispatch only to the 4 documented forms; `0 <= n <= 1024` accounts, then EOF; `--mode` ∈ {create, verify}; `--managed-dataset` defaults to unknown (fails closed); exit codes ∈ {0, 1, 2, 3} | `flag` (opaque), `strconv.Atoi` | A |
| GOBRA-SET-01 | names that reach privileged commands | `setuprule.ValidUsername/ValidGroup/ValidPool/ValidDataset/ValidDigest` | accepted names have a bounded length, use only their documented alphabet and start with a letter, so never with `-`; a pool is not a name ZFS reserves; every dataset component is nonempty and is neither `.` nor `..`; a digest is 64 lowercase hex digits | none | A |
| GOBRA-SET-02 | which disks may be overwritten | `setuprule.Approve`, `ApprovedDevices` | a nonempty `ApprovedDevices` is built only by `Approve`, from a private copy of the captured disks, and only when they equal the reviewed disks in order and identity, no path and no device number appears twice, every path was confirmed, destruction was allowed and no earlier run started a storage mutation; a refusal returns no disks. `nassetup.setupStorage` accepts no other device type | the unexported field (Go type checker, C-15); `nassetup` supplies the captured identities | A |
| GOBRA-SET-03 | retention | `setuprule.Expired` | the retention product stays within int64; zero keeps every entry | none. `nassetup.envInt` refuses an out-of-range limit instead of adjusting it | A |
| GOBRA-SET-04 | secret line | `setuprule.SecretLine` | an accepted line is nonempty, holds no control byte, and lost at most one line terminator | none | A |
| GOBRA-SET-05 | interrupted storage work | `setuprule.JournalPosition` | a storage step left `running` always reports as interrupted and blocks; one that needs manual recovery reports as interrupted exactly when it recorded a mutation, and stops blocking only once storage was verified and no mutation was recorded | none | A |
| GOBRA-IDN-01 | names and keys that reach an Authentik or Syncthing path | `identityrule.ValidKey/ValidDevice/Reserved` | an accepted key is 1 to 128 of `[A-Za-z0-9_-]`, so it is one path segment and never `.` or `..`; a device ID is eight groups of seven base32 characters; `Reserved` covers the bootstrap account, the automation account and every `ak-` account | none | A |
| GOBRA-IDN-02 | which Syncthing folders are managed | `identityrule.FolderFor/ManagedFolder` | an accepted folder ID is exactly `nas-` + username + `-backup`, and the returned username satisfies SET-01 | SET-01 | A |
| GOBRA-IDN-03 | where credentials are sent | `identityrule.Endpoint`, `LocalEndpoint`, `ParseEndpoint`, `ValidPublicHost` | an `Endpoint` is always `http://127.0.0.1:` + port in `[1, 65535]` + a path without `@`, `?`, `#` or `%`; a public host has no character that ends the host part of a URL early | the unexported fields (C-15); `strconv.Itoa` | A |
| GOBRA-IDN-04 | repeated and uncertain requests | `identityrule.Backoff/RetryAfter/Classify/Transient/MayResend` | every wait is between 250 ms and 5 s for every input; a change is never sent twice; a change counts as refused only for a 4xx other than 408, otherwise its outcome is uncertain | none | A |
| GOBRA-IDN-05 | administrator retention and account roles | `identityrule.Effective/AnotherAdministrator/Cancellable` | an active account has a role and no disabled marker; an inactive one has only that marker and is never an administrator; retention needs an administrator other than the one leaving; only a failed operation whose steps all completed or failed can be abandoned | `identity` supplies freshly read administrators | A |
| GOBRA-IDN-06 | Syncthing ownership | `identityrule.Foreign/MayDelete/SharedExactly/DeviceOwner` | nothing that exists without being owned is replaced; only an owned, existing, no longer desired object is deleted; a converged folder is shared with no device other than the desired ones and the local one; a device claimed by several users goes only to its current holder, and one the appliance did not create goes to nobody | `identity` supplies the observed and recorded objects | A |
| GOBRA-IDN-07 | addresses users make the appliance connect to | `identityrule.DialAddress` | an accepted address is `dynamic`, or `tcp://`/`quic://` with a host that is an IPv4 literal outside 0/8, 127/8, 169.254/16 and 224/3, an IPv6 literal in 2000::/3 or fc00::/7, or a name whose last label starts with a letter and is not `localhost` | what DNS answers for a name is not covered | A |
| GOBRA-IDN-08 | group names in joined headers | `identityrule.ValidGroup` | an accepted name has no `\|`, `,`, control byte or surrounding space, so it is one entry of a joined group header | the header itself is written by Authentik; its consumers are outside this package | A |
| GOBRA-IDN-09 | one reading approves one request | `identityplan.Read.grant`, `Take`, `Approval` | a refused approval is nil and spends nothing; an approval is issued only from a reading that is not yet spent and spends it, so a second request needs a new reading; an approval is taken once and only for the kind it was issued for | the unexported fields (Go type checker, C-15); `identity` mints a reading only after the reads that supply one request's state (`TestReadingsStartOnlyWhereTheStateWasJustRead`) | A |
| GOBRA-IDN-10 | account mutations | `Read.ApproveCreateUser/UpdateUser/Password/Deactivate/RetireBootstrap/BootstrapMember/ServiceAccount/RoleGrant/Token` | no account that is `Reserved` or has an invalid key is created, updated, given a password or deactivated; an account is created only if it is absent and an administrator is deactivated or demoted only when `AnotherAdministrator` holds for the administrators read for that request; a deactivation needs the managed mark; the bootstrap account is retired only with an enabled replacement administrator; the automation role goes only to an active service account; a token belongs to the automation account | `identity` reads the account state just before each request | A |
| GOBRA-IDN-11 | groups, providers, applications, outposts | `Read.ApproveGroup/Provider/Application/Outpost` | a group name is a role or the administrators group and only the administrators group is a superuser group; a provider or application is one of the three fixed launcher objects; only the embedded outpost is updated | fixed names only: these approvals claim no live-state freshness | A |
| GOBRA-IDN-12 | Syncthing mutations | `Read.ApprovePutFolder/PutDevice/DeleteFolder/DeleteDevice/Restart` | a put needs a managed folder or valid device ID and never replaces an object that exists without being owned; a delete needs `MayDelete` (owned, existing and no longer desired); a restart needs a pending configuration change | `identity` reads the live objects before each put and delete | A |
| GOBRA-IDN-13 | the HTTP clients accept only approvals | `identity.AuthentikClient`, `SyncthingClient` write methods | every mutating method takes an `*identityplan.Approval` and sends exactly the request its target describes; the zero target and a used or foreign approval send nothing | not Gobra: `identity` is outside what Gobra translates (closures, maps, generics), so this is the Go type checker plus `TestOnlyApprovedWritesReachTheHTTPClients` and the approval tests | C-20 |

### 2.6 Secret activation and remaining entry points (G4; ZFS/storage in G2)

| ID | Protects | Code | Property | Trusts | Tier |
|---|---|---|---|---|---|
| GOBRA-ACT-01 | closed command set | `ParseCommand`, `Command.Coordinated` | `ok ==>` the command is one of the 16 constants; `Coordinated()` is false exactly for Status, CheckAuthentikToken, ShowNtfyPassword, ShowZFSKey, ShowZFSKeyStdin and ShowAuthentikBootstrap | map pkg invariant | A |
| GOBRA-ACT-02 | exit statuses | `statusOf`, `App.report` | `statusOf` ∈ `[1, 255]`; a signal cause maps to 129, 130 or 143 | `errors.As`, `context.Cause` | A |
| GOBRA-ACT-03 | activation sequencing | `App.activate` | the flock is taken (`LOCK_EX\|LOCK_NB`) before `unlock`; once `Begin` succeeded, every return leaves the transaction terminal (Committed, CommitCleanupFailed, RolledBack, RollbackIncomplete) via exactly one `Abort` or `Commit` (TXN-02 tokens); `Swap` only after `prepare`, `install` and `v2StartUnits` succeeded; `startServices` needs the `*Swapped` token; `afterCommit` needs `Committed`; a cleanup error returns 125. `waitReady` is a trusted wrapper (C-11) | TXN-02..06; trusted `waitReady` | B |
| GOBRA-ACT-04 | setup mode has no post-setup authority | `activation.prepare`, `detectPostSetup`, `startServices` | invariant `v.post != nil ==> v.mode is RuntimeMode`; in SetupMode, `rotateBootKey`, `linkUnlockedEnvironment` and boot-credential retirement are unreachable | none | A |
| GOBRA-ACT-05 | staged secret table | `activation.prepare/prepareOptional/stage` | every `v.files` entry belongs to the fixed `(dir, name, owner, group)` table (for example `authentik/environment` → authentik:authentik, `state/bundle-signing-key` → root:root); staged holders are validated types only; environment files are built only with `secret.Join` from `Lit` and validated parts | SEC-03, SEC-04 | A |
| GOBRA-ACT-06 | install modes | `activation.install`, `App.installOutpost` | every secret lands with mode `0400` and the table owner; source files must be regular and not symlinks; `ready` is installed only after all files succeeded | SEC-11, FS-02, EXEC-01 | A |
| GOBRA-ACT-07 | private staging locations | `privateRuntimeBase`, `transactionDir` | base accepted only if `Lstat` shows a directory, not a symlink, owned by `UID`, with `perm & 077 == 0` (else `ExitRefused`); accepted `mktemp` output satisfies `txDir.Dir() == txRoot` | `os.Lstat`, `os.FileInfo`, `syscall.Stat_t` | A |
| GOBRA-ACT-08 | V2 units | `App.v2StartUnits` | `schemaVersion == "1"` and `startUnits != nil`, else `ExitRefused`; every returned unit came from `syspath.NewUnit` | `json.Unmarshal` (opaque) | A |
| GOBRA-ACT-09 | boot credential retirement | `activation.afterCommit`, `rotateBootKey` | the boot `api-token` is removed and links swapped only after `installOutpost` returned nil; the boot environment is removed only if `rotateBootKey` set `retireBootEnvironment`; the DB owner and mode are restored after `Store` | FS-02, EXEC-01 | A |
| GOBRA-ACT-10 | password acquisition | `App.unlock`, `readStdinLine`, `readToken`, `expectEOF` | the password passes `NewKeePassPassword`; on rejection the raw secret is destroyed; a session is returned only from `Database.Unlock` success (KP-02); readers hold `DumpsDisabled` (HARD-02) | SEC-06, KP-02 | A |
| GOBRA-ACT-11 | `nas-secrets` entry | `cmd/nas-secrets` `main`, `run`, `enterCoordinator`, `coordinatorArgs`, `exec` | `DisableDumps` first; `Umask(077)` before config load; an unknown command or extra args return `ExitUsage` without loading config; coordinated commands re-exec through the coordinator or validate the inherited token before `App.Run`; `--forward-termination` iff `activate-stdin`; `exec` returns a `txn.Exit` (a `uint8`), so its explicit range postcondition follows from the result type. The signal goroutine and `syscall.Exec` are trusted | `os/exec`, `syscall.Exec`; trusted wrappers | B |
| GOBRA-ZFS-01 | managed dataset identity | `cmd/nas-zfs` `settings.validate`, `validPath`, `validProperty` | `err == nil ==>` `Dataset` is `Pool`, `/` and at least one more component, none empty, `.` or `..`, at most 255 bytes; `Mountpoint` and `KeyFile` are clean absolute paths (PATH-01); the fingerprint property starts with a letter, contains a colon and stays in its alphabet; `Algorithm` ∈ {aes-128/192/256-gcm} | SET-01, PATH-01 | A |
| GOBRA-ZFS-02 | entry allow-list | `run` | `--publish-recovery-key` requires euid 0, one arg and `validPath`; only the 4 command names are accepted; the export arg is absolute and clean | `os.Geteuid` | A |
| GOBRA-ZFS-03 | encrypted creation rollback | `app.create`, `finishCreate`, `bootstrapCommand` | refuses unless `Encryption` and (administrator or euid 0 with `NAS_SETUP_ALLOW_ROOT=1`); refuses an existing dataset; the key reaches the temp file only through `InstallSecret`. On error after `created`, `destroy` is attempted; the temp key is always removed; a cleanup failure joins exit 125 (deferred closure refactored, R4) | EXEC-03, `nassecrets.App.ReadZFSKey` spec | A |
| GOBRA-ZFS-04 | mount guard | `app.unlock`, `requireManagedRoot` | `mountpoint == Mountpoint` is checked before any key read; if encrypted, the managed-root properties match and `stored == key.Fingerprint()` before `load-key`; success requires the mountpoint tool to return OK | SEC-10 | A |
| GOBRA-ZFS-05 | lock order | `app.lock`, `retryZFS` | order: stop path units, stop the protected target, unmount, unload key, remove the key file; `retryZFS` makes at most 120 attempts (`decreases 120 - attempt`); the wait is a trusted wrapper | trusted wrapper | B |
| GOBRA-ZFS-06 | recovery key export | `app.export`, `publishRecoveryKey` | administrator check, managed root, and a stored fingerprint matching the read key before `PublishZFSRecoveryKey`; the publisher path is SEC-11 | SEC-11, EXEC-03 | A |
| GOBRA-STO-01 | destructive plan validity | `cmd/nas-setup-storage` `plan.validate`, `minimumDevices`, `cleanUnder`, `virtualDisk` | topology minimums; `single` has exactly 1 device; ashift ∈ `[9, 16]`; every path is clean and under `/dev/`; sysPath under `/sys/devices/`; no device mapping, RAID or optical device; identity fields nonempty; pairwise no shared MajorMinor or sysPath and no sysPath ancestry | `strings.*`, PATH-01 | A |
| GOBRA-STO-02 | recheck before destruction | `applyPlan`, `createPool`, `ensureDataset`, `createArgs`, the `host` interface | `host.wipe` and `host.create` consume `Checked(disks)`, which only a successful `host.verify` of the same disks produces, so each `wipefs` and the `zpool create` needs its own fresh check; `host.run` cannot express `wipefs` or `zpool create`; the password travels only as a stdin payload of the encrypted-dataset helper | STO-05 | B |
| GOBRA-STO-03 | device alias trust | `trustedDevice`, `trustedParents`, `linkedNode`, `rootOwned` | terminates; every directory above the name is a real, root-owned directory that only root can write; the name is a root-owned block device, or one link whose target is a single name directly in `/dev` | `unix.Lstat`, `os.Readlink` | A |
| GOBRA-STO-04 | input bounds and order | `readPlan`, `readDisk`, `choice`, `number`, `execute`, `run` | the plan is plain lines, at most 64 devices and 1024 bytes a line; numbers are canonical decimals in range; argv and euid 0 are checked, then `DisableDumps`, before any stdin read | HARD-02, LINE-03 | A |
| GOBRA-STO-05 | meaning of a device check | `verifyDevices`, `verifyDisk`, `observe` | the evidence for each disk requires a descriptor opened with `O_EXCL`, whose file is a block device, whose kernel device number is the reviewed one, that is writable, and whose whole identity equals the reviewed one | A-12; `os.Readlink` and `os.ReadFile` on sysfs | A |

### 2.7 Privileged-operation admission: `oplockrule`, `opjournalrule` (group G3)

| ID | Protects | Code | Property | Trusts | Tier |
|---|---|---|---|---|---|
| GOBRA-OP-01 | operation class set | `oplockrule.Known`, `Classes`, `Normalize`; `oplock.NormalizeClasses`, `KnownClasses`; `nas-operation-run` `--class` | a class is known exactly when it is one of the nine names (`KnownSpec`); `Classes` lists them in sorted order; `Normalize` rejects the first unknown class by index before it reports an empty list, and otherwise returns a nonempty list of known classes that is strictly increasing by rank (sorted, no duplicates), contains every requested class and nothing else | none | A |
| GOBRA-OP-02 | coordination token grammar | `oplockrule.TokenValid`; `oplock.CancelReservation` | accepted exactly when the token is 32 bytes, each `0-9` or `a-f` (`TokenSpec`); uppercase, 31 or 33 bytes and non-hex are refused | none | A |
| GOBRA-OP-03 | class coverage | `oplockrule.Covers` | `res == CoverSpec(held, requested)`: true exactly when `appliance` is held or every requested class is held (both directions: a covering lock holds `appliance` or each requested class, and a lock that does is covering) | none | A |
| GOBRA-OP-04 | child admission to a held lock | `oplockrule.Admit`; `oplock.ValidateCoordinationToken` | `res == AdmitSpec(...)`: `Admitted` exactly when the token is well formed, another process holds the flock, the owner record carries the same token, and its class list is present and covers the request; the first failing condition names the verdict (`TokenMalformed`, `LockNotHeld`, `OtherOwner`, `NotCovered`), and `oplock` maps each to its message and acts on nothing else | the flock and the owner record are read by unverified code and passed in as facts | A |
| GOBRA-OP-05 | launch plan | `oplockrule.Decide`; `nas-operation-run` `run` | the lock is acquired (`PlanAcquire`) only without an inherited token, outside `--validate-current`, with an action and a command; with a token the parent is validated and the command inherits it (`PlanInherit`); `--validate-current` never launches or acquires | none | A |
| GOBRA-OP-06 | forwarded token | `oplockrule.ReplaceEnv`; `nas-operation-run` `run` | the child environment is the inherited entries without any `NAS_OPERATION_COORDINATION_TOKEN=` entry plus exactly one such entry, last, carrying the validated or newly created token; no other entry is dropped or added | none | A |
| GOBRA-OP-07 | command lookup | `oplockrule.SearchPath`, `HasSlash`, `Candidates`; `nas-operation-run` `lookPath` | a name containing `/` is used as given and never searched; otherwise the candidates are exactly `dir/name` for each `:`-separated element of the last `PATH=` entry of the child's own environment (`/bin:/usr/bin` without one), an empty element meaning `.` | `strings.Split` (stub), `os.Stat` and execution are unverified | A |
| GOBRA-OP-08 | journal open | `opjournalrule.Decide`; `opjournal.Open` | an existing journal resumes only when unfinished, of the known schema, of the same workflow and fingerprint, and not awaiting manual recovery; a finished journal is replaced only when its schema is known; every other combination is refused with the verdict that names the first failing check | the caller derives the facts from the decoded JSON | A |
| GOBRA-OP-09 | journal acknowledgement and verified recovery | `opjournalrule.DecideAcknowledge`, `DecideRecover`; `opjournal.AcknowledgeManualRecovery`, `CompleteVerifiedRecoveryStep` | acknowledgement is allowed only for an existing journal of this schema and workflow awaiting recovery; completing a failed step is allowed only for an existing journal of this schema, workflow and fingerprint whose current step is that failed step under manual recovery | the caller derives the facts from the decoded JSON | A |

Not verified: the flock, the owner-record file, `exec.Cmd` and the journal's JSON maps and persistence; step state writes in `opjournal` (`StartStep`, `CompleteStep`, `FailStep`) are unconditional map updates with no legality check, so they have no decision to verify.

### 2.8 V2 policy compilation: `v2policy`, `v2service` (group G3)

`internal/v2spec` gathers facts from the validated document and acts only on the `v2policy` (names: host paths, route paths, references) and `v2service` (service shape: storage, runtime, listeners, networks, GPUs, dependencies) verdicts, keeping its `policyError` codes and messages. Every verdict below is a pure function proved equal to its `*Spec` predicate; the first failing condition names the verdict, in the order the compiler used before the rules moved.

| ID | Protects | Code | Property | Trusts | Tier |
|---|---|---|---|---|---|
| GOBRA-V2P-01 | host paths a service may name | `v2policy.Path`, `Beneath`, `Contained`; `v2spec.absolutePath`, `beneath`, `checkHostPath` | `Path == PathSpec(value)`: a control byte is `PathControl`, a path not starting with `/` is `PathRelative`, and every other path syspath refuses is `PathUnclean`; `PathOK` means `syspath.CleanSpec`. `Beneath == BeneathSpec(root, path)` for a clean root (`requires syspath.CleanSpec(root)`; `Contained` carries the same precondition): `path` is `root` or continues it at a `/`, so `/a/bc` is not below `/a/b`. `Contained == PathOK` implies a clean path (no empty, `.` or `..` component, so no traversal; `!HasDotSegmentSpec`) that is below the root; control, relative and unclean are reported before `PathOutside` | `syspath.NewAbs` (verified); symlink resolution (`ResolveExisting`, `symlink-escape`) is unverified filesystem code | A |
| GOBRA-V2P-02 | storage resources and attachments | `v2service.Resource`, `Attach`, `CredentialFile`, `ComposeTarget`; `v2spec.validateResources`, `validateAttachments` | `Resource == ResourceSpec(...)`: `user` and `instance` scoped storage names `{user}` or `{instance}` in its template (`storage-template`), cache and ephemeral state is never backed up, and ZFS snapshot consistency needs a dataset. `Attach == AttachSpec(...)`: `AttachOK` implies the mount target is not among the service's earlier targets (`storage-conflict`), a Compose attachment names its service and a VM attachment its virtiofs tag (`vm-storage`); a file credential needs a mount path (`credential-attachment`) | the mount list is the order of declaration; cross-service overlap of resource paths is not a rule of the compiler (see §7.1) | A |
| GOBRA-V2P-03 | runtime, workload and unit shape | `v2service.Executable`, `Unit`, `Workload`; `v2spec.validateRuntime`, `validateWorkload` | `Executable == (syspath.CleanSpec(path) && path != "/")` (`runtime-command`); `Unit` is exact (see V2P-12); `Workload == WorkloadSpec(...)`: the kind is `daemon`, `job` or `session` and any other kind is `WorkloadKind` (`workload-kind`), an on-demand daemon needs `idleSeconds` and no daemon has schedules, a job has no activation or idle field, and a session has no lifecycle field and runs as direct OCI (`runtime-session`) | `syspath.NewUnit` | A |
| GOBRA-V2P-04 | listener ports | `v2service.Listener`; `v2spec.registerListener` | `Listener == ListenerSpec(...)` and requires ordered port bounds in 1..65535 and equal bounds for a single port (`listener-range`); only TCP and UDP are accepted (`listener-protocol`); only a single port may be remapped to a target port (`listener-target-port`); `ListenerOK` implies that no port from first to last satisfies `firewallrule.ManagementSpec` on that protocol (`listener-reserved`, through `firewallrule.ClaimsManagement`) | the JSON schema also bounds ports and selects the protocol; `portNumber` converts decoded numbers | A |
| GOBRA-V2P-05 | network isolation | `v2service.Network`, `ManagedBridge`, `ProfileVLAN`; `v2spec.validateServicePolicy` | `Network == NetworkSpec(...)`: a service names a profile or carries its own network, never both, and the profile exists; `NetworkOK` implies that a VLAN needs `isolated` on a managed OCI, Quadlet or Compose runtime, that an isolated session exposes no route or listener, and that every other isolated service runs on a managed bridged runtime. A profile VLAN needs `isolated` | `normalize.go` supplies the default modes | A |
| GOBRA-V2P-06 | route path encoding | `v2policy.Route`, `Unsafe`, `DotSegment`; `v2spec.canonicalRoute` | `Route == RouteSpec(raw, decoded, decodeOK)`: `RouteOK` implies the raw path starts at the root, neither the raw nor the percent-decoded form holds a control byte, a space of any Unicode width, `*`, `?`, `#`, `\`, `{` or `}` (Caddy expands braces as placeholders, so `%7b` and `%7D` are refused too), the decoding succeeded to valid UTF-8, and the decoded form has no `.` or `..` component, so `%2e%2e`, `%2f..%2f`, `%00` and `%5c` are refused. `Unsafe` is stated on UTF-8 bytes; `TestUnsafeMatchesTheRuneRule` checks it against `unicode.IsSpace` for every code point | `url.PathUnescape` and `utf8.ValidString` produce `decoded` and `decodeOK`; `filepath.Clean` and `cases.Fold` produce the canonical form | A |
| GOBRA-V2P-07 | reserved route prefixes | `v2policy.Outpost`, `Reserved`; `v2spec.canonicalRoute`, `routeRegistry.add` | `Outpost == BeneathSpec(OutpostPrefix, canonical)`: no route sits at or below `/outpost.goauthentik.io`. `Reserved == (!owner && BeneathSpec(prefix, canonical))`: only the Cockpit service may claim `/cockpit` | the Cockpit admission itself is V2-07 (`v2request.CockpitRoute`) | A |
| GOBRA-V2P-08 | route registry | `v2policy.Register`; `v2spec.registerRoute` | `Register == RegisterSpec(...)`: the same path twice is `route-conflict`, and a root route with any other route on the site is `route-overlap`; admission preserves `RegistryInv` (a site holds each path once and the root route holds the whole site) | the registry is a map keyed by canonical path, one per site and per hostname | A |
| GOBRA-V2P-09 | route authentication and capability references | `v2policy.RouteAuth`, `Declared`, `Contains`; `v2spec.declareCapabilities`, `routeRegistry.add` | `RouteAuth == AuthSpec(...)`: the mode is one of `routerule.ModeSpec`, an identity route names a capability the service lists or the implicit `access` (`capability-reference`), no other route names one (`route-auth`). `Contains == ContainsSpec`: a repeated capability id is `capability-duplicate`; a credential, storage resource or network profile is referenced only when declared (`missing-reference`) | the schema requires an `auth` object | A |
| GOBRA-V2P-10 | GPU passthrough | `v2service.Accelerator`; `v2spec.validateAttachments` | `Accelerator == AcceleratorSpec(...)`: a VM gets a GPU only by `passthrough` of a full PCI address `pci:DDDD:BB:SS.F` (four, two and two hexadecimal digits and a function 0 to 7, the grammar of the libvirt projection, `pciAt`; `gpu-passthrough`), a Compose request names its target, and every non-VM request requires shared mode (`gpu-mode`) | none | A |
| GOBRA-V2P-11 | dependency edges | `v2service.Dependency`; `v2spec.validateDependencies` | `Dependency == DependencySpec(...)`: `DependencyOK` implies the target is not the service itself, not among its earlier targets, declared, enabled when the service is, a condition of `started`, `ready` or `completed` (any other is `DependencyCondition`), a job for `completed`, and a non-job with readiness probes for `ready` | the cycle check (`dependency-cycle`) remains the unverified Kahn pass in `v2spec` (see §7.1) | A |
| GOBRA-V2P-12 | units a document may own | `v2service.Unit`, `Owned`, `ReservedUnit`; `v2spec.validateRuntime`; `cmd/nas-v2` `reconcileOwnable`, `systemdProjector.owner`, `runtimeProjection.unit`, `reconcileLifecycle.units` | `Unit == (syspath.UnitSpec(u) && unitSuffixSpec(u) && !ReservedUnitSpec(u) && !generatedSpec(u))`: a `runtime.type: systemd` unit is a valid unit name of the six types that is neither reserved for the appliance (the init system, `sshd`, `caddy`, `firewalld`, `nftables`, `dbus`, `cockpit-*`, `postgresql`, `podman`, ZFS, the Authentik worker and migration units, and the unlock, setup, bootstrap, first-start, Caddy, firewall, management-guard, installation, managed-services, protected-services and secret units; the units V2 adopts by design stay allowed) nor in the `nas-v2-` namespace of generated units (`runtime-unit`). `Owned == (valid && (generated || !reserved))`: the projection and the reconciler link, start and stop only units for which `Owned` holds, and only `nas-protected-services.target` is additionally allowed as a drop-in target | `syspath.NewUnit` (verified); the denylist is a list of prefixes, so a new appliance unit must be added to `ReservedUnitSpec` and `ReservedUnit` together; an allowlist is not possible because `runtime.type: systemd` admits any packaged native unit (`managed-services-v2-spec.md` §10.1) | A |

Not verified: symlink resolution of host paths, the percent-decoding and case folding of route paths, the listener conflict map, JSON schema validation, and the dependency cycle check.

**Counts (all of §2):** 142 tier-A and 25 tier-B requirements, 1 requirement (GOBRA-IDN-13) in tier C and 1 retired row (GOBRA-STATE-02); 20 tier-C exclusions (§3.2).

## 3. Feasibility tiers

- **A**: fully verified. Only §4 stub contracts are trusted, plus the existing `Must*` constructors.
- **B**: verified core with a narrow, registered trusted wrapper around code Gobra cannot handle.
- **C**: out of Gobra scope. The concrete reason and the covering test are recorded instead.

### 3.1 Per package

| Package | Group | Tier | Trusted wrappers (body moved verbatim, R7) | Blocking constructs found by probe |
|---|---|---|---|---|
| `internal/syspath` | G2 | A | `refuse` (the panic behind `Must*`, `ensures false`; `tests/test_go_tooling.py` allows only valid literals there); ghost lemmas `sliceBytes`, `concatBytes`, `slashByte` (the bytes of a substring, a concatenation and `"/"`, which Gobra does not model) | none |
| `internal/secret` | G1 | B | none | `clear`, closures (`fail`), range over a string, range over variadic, keyword `in` |
| `internal/lineio` | G1 | A | none | keyword `old`, deferred closure |
| `internal/hardening` | G1 | A | none | none |
| `internal/cmdexec` | G2 | B | `spawnAndWait` (goroutine, `Cancel` closure), `killGroup` (`exec.Cmd.Process`) | goroutine with closure, `defer func`, `Cmd.Cancel` |
| `internal/keepass` | G2 | A (+B hyper, proven) | none | none |
| `internal/config` | G2 | B | `decode` (opaque `json.Decoder`; the contract grants no knowledge of the decoded fields. Without it the stub left `raw` at its zero value and every path after the schema check was unreachable, so the proof was vacuous) | `abs` closure |
| `internal/hostfs` | G3 | A | none | keyword `before` |
| `internal/txn` | G3 | B | none | `strings.SplitSeq` (range over func) |
| `internal/stateio` | G3 | B | `authorityTree` (WalkDir callback), `manifestMAC` (passes the `sha256.New` function value), `decodeFrame` (opaque decoder for the Python coordinator's frames) | `defer func`, keyword `exists`, range over a string, function values |
| `internal/v2apply` | G3 | B | none (C-19 tracks OS semantics) | Returning deferred calls (`files.go`, `defer dir.Close()`) and consistency checking remain off; verified with `GOBRA-V2-01..04` guards (`checkRootCandidate`, `locate`, `pair`, `checkBundleFile`, `entriesFor`, `stage`, `install`, `PrepareStorageIn`). |
| `internal/v2request` | G3 | A | none | none |
| `internal/unlockapi` | G5 | B | `peerUID` (`SO_PEERCRED` through a `RawConn.Control` closure), `release` (calls a `context.CancelFunc`) | embedded `net.Listener` and `net.Conn` (fails translation for every importer, §5.4; R10) |
| `internal/cockpitapi` | G5 | B | HTTP handler/server files (`actions.go`, `capabilities.go`, `firststart.go`, `server.go`, `status.go`, `types.go`) excluded via `"only_files_with_header": true` (§5.3) | verifies `auth.go` (`PeerPolicy.Authorize`, `NewPeerPolicy`) and `ids.go` (`NewJobID`, `NewPlanDigest`, `NewServiceMode`, `NewDevices`, `Devices.Strings`) |
| `internal/setupkp` | G5 | B | none | keyword `exists`, `for range` |
| `internal/nassecrets` | G4 | B | `waitReady` (select, HTTP), `asFail`, `asSignal` and `asStep` (`errors.As` targets), `decodeV2State` (opaque decoder), `sprintf` and `fprintln` (variadic forwarding) | keywords `get`, `rel`; closure slices; `select` |
| `internal/setuprule` | G5 | A | none | none |
| `internal/identityrule` | G5 | A | none | keyword `exists` as a parameter name |
| `internal/identityplan` | G5 | A | none | keyword `exists` as a parameter name |
| `internal/staterule` | G3 | A | none | none |
| `internal/backuprule` | G3 | A | none | none |
| `internal/firewallrule` | G3 | A | none | none |
| `internal/routerule` | G3 | A | none | none |
| `internal/oplockrule` | G3 | A | none | none |
| `internal/restorerule` | G3 | A | none | none |
| `internal/v2policy` | G3 | A | none | none |
| `internal/v2service` | G3 | A | none | none |
| `internal/opjournalrule` | G3 | A | none | keyword `exists` as a parameter name |
| `cmd/nas-unlock-api` | G5 | B | `closeOnSignal` (signal goroutine), `usage` (`FlagSet.Usage` function field) | build-tagged duplicate declarations |
| `cmd/nas-secrets` | G4 | B | signal goroutine, `syscall.Exec` path | `range` over a channel in a goroutine |
| `cmd/nas-keepass-setup` | G5 | B | `processArgs` (`os.Args` read; two reads of an imported global are unrelated in Gobra) | keyword `in`, `for range n` |
| `cmd/nas-cockpit-api` | G5 | B | `usage`, `lookupAction` (map of function values; contract restates the literal's keys and arities), `containsHelp` (`ContainsFunc` callback), `parseWith`, `dispatch` (function values), `withoutIndex` (`append`/`Clone` over a wildcard-readable slice), `runWorker` and `execute` (native worker boundary, proof pending; the response is encoded with `nascommon.MarshalIndentJSON` inside the trusted body), `decodeObject`, `decodeString`, `decodeStrings`, `jsonObject.field` (opaque decoder; decoded `RawMessage` values are complete, hence non-empty, JSON values), `processArgs` | keywords `in`, `match`; map of function values; closures returned by `parseOperation` (R4: named functions) |
| `cmd/nas-zfs` | G2 | B | `loadSettings` (opaque `json.Decoder`; grants no knowledge of the fields), `watchSignals` and `releaseSignals` (signal goroutine), `waitRetry` (`select`), `processArgs` | keywords `get`, `in`; `select`; `defer func` |
| `cmd/nas-setup-storage` | G2 | A | `processArgs`; ghost `attest` (turns the facts of STO-05 into evidence) | keywords `apply`, `seq`, `exclusive`; constants inside functions |
| `cmd/nas-v2` | G3 | B | `readDescriptor`, `decodeDescriptor`, `readExecDescriptor` (opaque `json.Decoder`); non-`+gobra` orchestration files excluded via `"only_files_with_header": true` (§5.3) | Gobra v26.09 aborts during desugaring (`MapT`/`interface{}` casts in type switches) on the full orchestration package, so `"only_files_with_header": true` scopes verification to `comparison.go` (`outputPrefix`, `sortedIndices`), `cleanup.go`, and `exec_runner.go`. |

### 3.2 Tier C exclusions

| # | Excluded property | Reason | Covering tests |
|---|---|---|---|
| C-01 | every created `Secret` is destroyed on every path | Viper permissions are affine: dropping a predicate is not an error, so a leak cannot be shown | `TestDestroyZeroisesEveryCopy`; `tests/test_secret_security_fuzz.py` |
| C-02 | Unicode case folding matches Python `casefold` | x/text tables; no model | `TestStrengthFloor` |
| C-03 | verifier material is byte-identical to Python `json.dumps` | needs a JSON model of Python | `TestVerifierMatchesPythonGolden` |
| C-04 | `fmt`/`slog` dispatch actually calls the redacting methods | dynamic formatting dispatch in stdlib | `TestSecretNeverFormats`, `TestUnmarshalIntoSecretIsRefused` |
| C-05 | child process lifecycle (pipe EPIPE, SIGTERM then grace then SIGKILL, process group kill) | OS processes and goroutines | `TestChildExitWithUnreadPayload`, `TestCancellationWithUnreadPayload`, `TestInstallSecretPipesExactBytesUsingNoninteractiveSudo` |
| C-06 | kernel semantics of `RENAME_NOREPLACE`, `O_NOFOLLOW`, `O_EXCL`, `link(2)`, `os.Root` confinement and `/proc/self/fd` | no filesystem state model; only the flags passed are proven | `TestMoveRefusesExistingDestination`, `TestMoveDoesNotTraverseSymlinkedParent`, `TestLinkFallbackPreservesAnExistingDestination`, `TestRootFileOperationsUseTheNamedEntry`, `TestWriteNewPrivateFileRefusesExistingAndEscapes`, `TestInstallPrivateFileRefusesSymlinksAndAtomicallyReplacesDestination`, `TestExtractRefusesExistingSymlinkAncestor`, `TestReplaceAndRemoveRefuseSymlinkAuthority` |
| C-07 | external tool semantics (GNU `mv/rm/install/test/realpath`, `systemctl`, `keepassxc-cli`, `zfs`, `zpool`, `wipefs`) | outside the program | `TestDirectFSRejectsAnOccupiedDestination`, `txn_test.go` fault injection, `tests/test_nas_secrets_blackbox.py`, `cmd/nas-zfs` and `cmd/nas-setup-storage` tests, QEMU suite |
| C-08 | the Cockpit job and service ids | the `regexp` stub has no matching semantics | `TestCLIRejectsBeforeDispatch` |
| C-09 | JSON decoder semantics (unknown fields, duplicate keys, surrogate replacement) | opaque decoder | `TestBodyContract`, `TestCLIRejectsInvalidJSON`, `TestExecute` |
| C-10 | HTTP transport policy (timeouts, keep-alive, peer credentials) | `net/http` server internals | `TestSameOrigin`, `TestGroupHeaderParsing`, `tests/test_unlock_api.py` |
| C-11 | Authentik readiness wait and signal forwarding | `select`, timers, HTTP | `tests/test_nas_secrets_blackbox.py`, `tests/test_contract_identity.py` |
| C-12 | state digest order equals the Python digest; extraction stream framing | `fs.WalkDir` order and `bufio` | `TestExtractDropsUncommittedFiles`, `TestReplaceAuthorityPreservesLocalPolicy`, `tests/test_state.py` |
| C-13 | the contents of sysfs | kernel interface | `TestObserveReadsTheKernelIdentity`, `TestDeviceCheckRefusesOtherFiles`, QEMU suite |
| C-14 | `nasblackbox` build policy | test-only build, excluded from the job | `tests/test_unlock_api.py` |
| C-15 | compile-time misuse rejection | Go type checker, not Gobra | `TestTypestateRejectsMisuseAtCompileTime` |
| C-16 | integer overflow, by `--overflow` | Gobra v26.09 `--overflow` crashes in `OverflowChecksTransform`, which has no case for `break`/`continue`, closure calls, effectful conversions or slice literals (gobra#1132), so the mode cannot run on these packages. Overflow mode unavailable; manual range proofs at: `unlockapi.readUnlockRequest` (`0 < ContentLength <= MaxBodyBytes` before `make`), `unlockapi.ceilSeconds` (`d <= FailureBackoffMax`), `Throttle.failures` (`<= 7`) and `connectionCount.n` (`<= MaxConnections`) by mutex invariant, `unlockapi.backoff` (`32*FailureBackoffBase <= FailureBackoffMax <= 2^62`), `secret.ReadLine` (`requires maxRunes <= MaxLineRunes`; the buffer-doubling site asserts `2*cap(buf) <= 2*MaxLineRunes*UTFMax`; `runes <= maxRunes` and `len(buf) <= maxRunes*UTFMax` are loop invariants), `lineio.Stdin.Line` and `PlainLine` (`len <= MaxLineRunes*UTFMax`, `reads <= 257`), and the index loops whose invariants bound `i + size <= len(b)` (`NewStrongKeePassPassword`, `UnquoteJSONString`, `hex4`), `staterule.StreamLimit` and `RestoreSpace` (asserted constant bounds below 2^63), `staterule.Admit` (`total + size <= limit`). Not covered: `secret.Join` total length (bounded only by memory), arithmetic outside these sites | Go tests; re-enable `--overflow` when upstream is fixed |
| C-17 | STATE-05 mode-subset clause (`Mode ⊆ 0750/0640` and the inherited `&0775\|0700`, `&0664\|0600` masks) | Gobra v26.09 has no bit-vector reasoning for `&`/`&^` on `fs.FileMode`; the branch structure of `policyFor` is verified for crash freedom only | `TestReplaceAuthorityPreservesLocalPolicy`, `tests/test_state.py` |
| C-18 | TXN-08 exact argv literals and the `*StepError` code mapping | the argv is a literal at each call site; EXEC-01 proves `Argv` equals program plus arguments, and txn proves the `Root` preconditions and crash freedom only | `ops_test.go`, `TestDirectFSRejectsAnOccupiedDestination`, `txn_test.go` |
| C-19 | V2-01..04 effect ordering and V2-05 publication caller | The CI proof proves predicates in `internal/v2request`. Bundle execution, lock lifetime, and generation validation, sealing and selection still need caller proofs. | `TestRollbackAndRetry`, `TestRollbackFailureRetainsCopyAndRestoresOtherFiles`, `TestUnpublishedCandidateCanBeDiscardedAfterCollision`, `TestPrepareStorageDir`, `TestGenerationSelectionBoundaries` |
| C-20 | IDN-13 approvals reach the HTTP clients; every reading is minted right after its own fresh reads | Gobra v26.09 cannot translate `internal/identity` (closures, maps, generics). The unexported `Approval` and `Target` fields make an approval unforgeable, and the clients' mutating methods accept nothing else. `TestOnlyApprovedWritesReachTheHTTPClients` (AST) fails if a request is sent without an approval, `TestReadingsStartOnlyWhereTheStateWasJustRead` limits where a reading starts, and `freshness_test.go` fails if a request is decided on state read before an earlier request. |

## 4. Trusted stubs and assumptions

### 4.1 Rules for stubs

- Each import path lives in **exactly one** stub root. *Probe:* the first include root that contains a path wins, and same-path directories in later roots are ignored, not merged. Several `.gobra` files in **one** directory do merge.
- A directory counts even when it only holds subpackages: `stubs-exec/os/` (parent of `os/exec`) hides `stubs-fs/os` and fails with "No files belonging to package os" (*probe*). The include order in §5.3 therefore puts the root of each parent package (`path`, `os`, `net`) before the roots of its subpackages. The same rule bites `log`: an empty `stubs-secret/log/` (holding only `slog/`) hid `stubs-unlock/log` and produced "No files belonging to package log", so `log`, `log/slog` and `log/syslog` all live in `stubs-unlock` (*probe*).
- A job must resolve the imports **and the declarations** (signatures, struct fields, globals) of every package it transitively imports. Bodies of imported packages, and bodies of `trusted` functions, are not type-checked (*probe*). Every job therefore needs every stub root.
- Include roots shadow Gobra's bundled stubs. To extend a bundled package (`errors`, `strings`, `bytes`, `sync`, `net`, `time`), copy the bundled files, keep their license headers, and put the additions in a `<pkg>_ext.gobra` file in the same directory. The `strconv` override extends the bundled declarations with `FormatFloat`.
- Generic stdlib functions get **monomorphic** declarations for the single instantiation used in verified bodies (*probe:* works). Other instantiations must sit in trusted wrappers.
- Every function needs `decreases _` (package initialisers require termination). Interface methods take no wildcard measure: Gobra rejects `decreases _` there (*probe*).
- A struct may not embed an imported type (*probe:* "Imported types are not yet supported as embedded interface names"). Model a promoted field as a named field with the embedded type's name, and declare promoted methods on the outer type (`exec.ExitError`).
- Every stub file carries the `// +gobra` header (§5.3).
- Constants copy the values of `golang.org/x/sys/unix` `zerrors_linux_amd64.go`. No proof may depend on a numeric value, except `S_IFMT` masking and the `net/http` status codes.
- A function that writes to memory requires write access to it. Without that, Gobra keeps every fact about the old contents, so a buffer from `make` still counts as zeros after `rand.Read` or `io.ReadFull`. A function whose writes cannot be described (`json.Unmarshal`, `Decoder.Decode`) has `requires false` and is callable only from a trusted wrapper.
- Contracts restate the cited documentation and nothing more. A declaration without a contract is the default.

### 4.2 Stub inventory

Docs: `pkg.go.dev/<path>`, or man pages at `man7.org`. "Decl" means declaration only, with no contract.

| Import path | Root (owner) | Functions and types | Minimal contract (documented behaviour) |
|---|---|---|---|
| `fmt` (existing) | `stubs` (G2) | `Errorf`, `Sprint`, `Sprintf`, `Fprintf`, `Fprintln`, `Fprint`, `Printf`, `Println`, `Appendf`, `State` | `Errorf`: non-nil error ("returns the string as a value that satisfies error"); others decl |
| `errors` (override) | `stubs` (G2) | bundled `New/Is/As/Unwrap` plus `Join` | `Join`: result nil iff every argument is nil ("Join returns nil if every value in errs is nil"; it otherwise "returns an error that wraps the given errors") |
| `strings` (override) | `stubs` (G2) | bundled set plus `NewReader`, `Reader.Read`, `Builder` (`WriteString`, `WriteByte`, `WriteRune`, `Write`, `String`, `Len`, `Grow`, `Reset`), `Cut`, `CutPrefix`, `Compare`, `NewReplacer`, `(*Replacer).Replace` | `ContainsAny(s, chars)` false `==>` no byte of `s` is an ASCII byte of `chars`; `Split(s, sep)`, `sep != ""`: no element contains `sep`, and `len == 1` if `s` lacks `sep`; `HasPrefix/HasSuffix` pure (bundled) |
| `bytes` (override) | `stubs` (G2) | bundled `Equal`; `Buffer` (`Bytes`, `String`, `Len`, `WriteString`, `WriteByte`), `HasSuffix`, `Join`, `Split`, `Contains`, `TrimSpace`, `Trim`, `HasPrefix`, `NewReader`, `Compare`, `EqualFold` | `Equal` pure (bundled); `EqualFold` true for equal contents; others decl |
| `path` (existing) | `stubs` (G2) | `Clean`, `Dir`, `Base`, `Join` | existing; add: input starting `/` `==>` result starts `/` for `Clean` and `Dir` (Clean rule 4: rooted path) |
| `regexp` (existing) | `stubs` (G2) | `MustCompile`, `QuoteMeta`, `ReplaceAllStringFunc`, `MatchString`, `FindStringSubmatch`, `FindAllIndex`, `NumSubexp` | `FindStringSubmatch`: `nil` or `len == 1 + NumSubexp()`; `FindAllIndex`: pairs with `0 <= start <= end <= len(b)`; no matching semantics |
| `slices` | `stubs` (G2) | `Contains([]string, string)`, `Index([]string, string)`, `Clone([]string)`, `Equal([]string, []string)`, `Sort([]string)`, `Reverse([]string)`, `Sorted`, `Compact`, `Concat` (string slices), `SortStableFunc([]int, func(int, int) int)` | `Index` ∈ `[-1, len)`; `Clone` same length and elements; `Contains` iff some element equals; `SortStableFunc` preserves valid permutation bounds `0 <= x[i] < len(x)` when initialized to indices. `SortFunc` and `Clone([]AccountPassword)` are not declared: a stub cannot import `secret`, so they stay in the `sortedInputs` wrapper |
| `sort` | `stubs` (G2) | `Strings`, `Ints` | decl |
| `math` | `stubs` (G2) | integer-limit constants, `NaN`, `Inf`, `IsNaN`, `IsInf`, `Signbit` | decl |
| `math/big` | `stubs` (G2) | `Rat` (`NewRat`, `SetString`, `Cmp`), `Int` (`SetString`, `Cmp`), `Float` (`NewFloat`, `Int`), `Accuracy` (`Below`, `Exact`, `Above`) | decl |
| `reflect` | `stubs` (G2) | `Value`, `Type`, `MapIter`, the `Kind*` constants, `ValueOf`, `TypeOf`, `DeepEqual` | decl |
| `time` (override) | `stubs` (G2) | bundled set plus `After`, `NewTimer`, `Timer.Stop`, `RFC3339Nano`, `Duration.Seconds`, `Time.Format`, `Time.Compare` | bundled; others decl |
| `context` | `stubs` (G2) | `Context`, `CancelFunc`, `CancelCauseFunc`, `Background`, `WithTimeout`, `WithDeadline`, `WithCancelCause`, `WithoutCancel`, `Cause`, `DeadlineExceeded` | `WithTimeout` returns a non-nil cancellation function implementing `CancelSpec`. `Background`, `WithoutCancel`: non-nil ("returns a non-nil … Context") |
| `unicode`, `unicode/utf8`, `unicode/utf16` | `stubs` (G2) | `IsControl`, `IsSpace`; `Valid`, `ValidString`, `RuneCount`, `RuneCountInString`, `DecodeRune`, `DecodeRuneInString`, `AppendRune`, `RuneError`, `UTFMax`; `IsSurrogate`, `DecodeRune`, `EncodeRune` | `DecodeRune`: `len(p) == 0 ==> size == 0`, else `1 <= size <= min(4, len(p))`; `RuneCount <= len(p)`; `AppendRune` appends 1 to 4 bytes; `IsSurrogate(r) == (0xd800 <= r < 0xe000)` |
| `encoding/json` | `stubs` (G2) | `Unmarshal`, `UnmarshalTypeError.Field`, `Marshal`, `MarshalIndent`, `Valid`, `RawMessage`, `Number` (`Float64`, `Int64`, `String`), `NewDecoder` (`Decode`, `UseNumber`, `DisallowUnknownFields`), `NewEncoder` (`Encode`, `SetIndent`, `SetEscapeHTML`) | decl (decoded values are arbitrary); `RawMessage = []byte` is an alias because Gobra rejects `string(RawMessage)` on a named slice |
| `flag` | `stubs` (G2) | `NewFlagSet`, `FlagSet` (`String`, `StringVar`, `Bool`, `Int`, `IntVar`, `Parse`, `Arg`, `Args`, `NArg`, `Usage`, `Visit`, `SetOutput`, `PrintDefaults`), `ContinueOnError`, `ErrHelp` | `NewFlagSet` initializes a callable `Usage` implementing `UsageSpec`. Flag getters return non-nil pointers ("returns the address of a … variable") |
| `sync` (override) | `stubs` (G2) | bundled `Mutex`, `WaitGroup` plus `Once` | bundled; `Once` decl |
| `os/exec`, `net/url` | `stubs-exec` (G2) | `Cmd` (fields used, `Output`, `CombinedOutput`, `Environ`), `Command`, `CommandContext`, `LookPath`, `ExitError` (`Stderr`, `ExitCode`, `Sys`); `URL{Scheme, Host, User}`, `Parse`, `(*URL).String`, `Port`, `Hostname` | `ExitError.ExitCode`: -1 if signalled ("returns -1 if the process hasn't exited or was terminated by a signal"); others decl |
| `crypto/hmac` | `stubs-secret` (G1) | `Equal`, `New` | `Equal`: pure, true iff the contents are equal; `New` decl |
| `crypto/subtle` | `stubs-secret` (G1) | `ConstantTimeCompare` | result ∈ {0, 1}; 1 iff the lengths and contents are equal |
| `crypto/rand` | `stubs-secret` (G1) | `Read`, `Text` | `Read`: writes `b`, `err == nil && n == len(b)` ("never returns an error, and always fills b entirely", Go ≥ 1.24); `Text`: nonempty, RFC 4648 base32 alphabet (no `/`) |
| `crypto/sha256`, `hash` | `stubs-secret` (G1) | `New`, `Sum256`; `Hash` | `Write` appends to the ghost value `Written()` and never fails ("It never returns an error") |
| `encoding/hex`, `encoding/base64` | `stubs-secret` (G1) | `EncodeToString`, `DecodeString`, `Encode`, `EncodedLen`; `RawStdEncoding.EncodeToString` | `EncodedLen(n) == 2*n`; `len(EncodeToString(b)) == 2*len(b)`; `DecodeString` `err == nil ==> len == len(s)/2`. Output digits are `0-9a-f` |
| `golang.org/x/crypto/{argon2,bcrypt,scrypt}` | `stubs-secret` (G1) | `IDKey`, `Version`; `GenerateFromPassword`; `Key` | `IDKey`, `Key`: result length `keyLen` ("returning a byte slice of length keyLen") |
| `golang.org/x/text/cases` | `stubs-secret` (G1) | `Fold`, `Caser.Bytes`, `Caser.String` | decl |
| `log/slog` | `stubs-secret` (G1) | `Value`, `StringValue` | decl |
| `os` | `stubs-fs` (G3) | `DirEntry`, `File` (`Read`, `ReadDir`, `Write`, `Close`, `Fd`, `Stat`, `Chmod`, `Chown`, `Sync`, `Seek`, `Name`), `Root` (all methods used), `OpenRoot`, `OpenFile`, `Open`, `Pipe`, `NewFile`, `Stat`, `Lstat`, `Remove`, `Rename`, `Link`, `Symlink`, `Chdir`, `Mkdir`, `MkdirAll`, `MkdirTemp`, `CreateTemp`, `Chmod`, `Chown`, `ReadFile`, `WriteFile`, `ReadDir`, `SameFile`, `ErrExist`, `Readlink`, `Getenv`, `LookupEnv`, `Environ`, `Executable`, `Geteuid`, `Getuid`, `Getgid`, `Getpid`, `Getppid`, `Exit`, `Args`, `Stdin/Stdout/Stderr` (with `dup pkgInvariant` read access), `FileInfo`, `FileMode`, `Mode*`, `O_*`, `PathError`, `ErrNotExist`, `Interrupt`, `Signal` | `Read`: `0 <= n <= len(p)` (io.Reader doc); `Write`: `n < len(p) ==> err != nil` (io.Writer doc); `err == nil ==> res != nil` for constructors; `Exit` ensures `false` |
| `cmp`, `maps` | `stubs-fs` (G3) | String `Compare` and `Or`, object-map `Keys` and `Clone`, string-to-string map `Equal` and `Copy` | decl |
| `encoding/xml` | `stubs-fs` (G3) | XML decoder, token types, element copy and escaping | decl |
| `net/netip` | `stubs-unlock` | Address and prefix parsing, IPv6 detection, masking and formatting | decl |
| `go.yaml.in/yaml/v3`, `github.com/santhosh-tekuri/jsonschema/v6` | `stubs-fs` (G3) | YAML nodes (including `Node.Encode`), encoder and decoder; JSON schema loading, compilation and validation | decl |
| `os/user` | `stubs-fs` (G3) | `Lookup`, `LookupGroup`, `LookupGroupId`, `Current`, `User`, `Group` | `err == nil ==> res != nil` |
| `io`, `io/fs` | `stubs-fs` (G3) | `Reader`, `Writer`, `ByteReader`, `EOF`, `ErrUnexpectedEOF`, `ReadFull`, `ReadAll`, `Copy`, `CopyN`, `Discard`, `WriteString`, `LimitReader`, `LimitedReader`, `SeekStart`; `FileMode` (`Perm`, `IsDir`, `IsRegular`), `FileInfo`, `DirEntry`, `ReadDir`, `ValidPath`, `WalkDir`, `WalkDirFunc`, `ErrExist`, `ErrNotExist`, `ModeSymlink`, `ModePerm` | `ReadFull`: `n == len(buf)` iff `err == nil`; `ReadAll`: on success the result is a fresh, caller-owned slice (full permission); `Perm` is `pure` (`m & ModePerm`); `ValidPath(n) ==> n != "" && n[0] != '/'` |
| `path/filepath` | `stubs-fs` (G3) | `Separator`, `WalkDir`, `Abs`, `Ext`, `IsAbs`, `IsLocal`, `Clean`, `Dir`, `Base`, `Join`, `Rel`, `EvalSymlinks`, `ToSlash` | `IsLocal(p) ==> p != "" && p[0] != '/'`; `ToSlash` decl |
| `golang.org/x/sys/unix` | `stubs-fs` (G3) | `Open`, `Openat`, `Close`, `Fstat`, `Flock`, `Fstatat`, `Lstat`, `Stat`, `Mkdirat`, `Fchown`, `Fchmod`, `Linkat`, `Unlinkat`, `Renameat`, `Renameat2`, `Symlinkat`, `Setrlimit`, `Prctl`, `IoctlGetTermios`, `IoctlSetTermios`, `MemfdCreate`, `Dup3`, `Exec`, `Major`, `Minor`, `Stat_t`, `Rlimit`, `Termios`, `Errno`, constants | `Open/Openat/MemfdCreate` yield a nonnegative owned descriptor on success. `Close` consumes `Fd(fd)`. `F*stat*` require and return `acc(st)`. Successful `Setrlimit` issues `CoreLimitZero` for `RLIMIT_CORE` with both limits zero. Successful `Prctl` issues `ProcessNotDumpable` for `PR_SET_DUMPABLE` with argument zero. These tokens model the operating system effects of the calls. |
| `syscall`, `bufio`, `runtime` | `stubs-fs` (G3) | `Stat_t`, `Flock`, `CloseOnExec`, `Umask`, `Kill`, `Exec`, `SIG*`, `Signal`, `SysProcAttr`, `WaitStatus`, `Ucred`, `GetsockoptUcred`, `SOL_SOCKET`, `SO_PEERCRED`, `RawSyscall6`, `SYS_PRCTL`, `PR_SET_PDEATHSIG`, `O_NOFOLLOW`, `O_NONBLOCK`; `NewScanner`, `Scanner` (`Scan`, `Text`, `Err`), `NewReaderSize`, `Reader.ReadSlice`; `LockOSThread` | decl |
| `os/signal` | `stubs-activation` (G4) | `Notify`, `NotifyContext`, `Stop` | `NotifyContext` returns a non-nil stop function implementing `context.CancelSpec` |
| `log`, `log/slog`, `log/syslog` | `stubs-unlock` (G5) | `New`, `Logger`; `slog.Value`, `slog.StringValue`; `syslog.New`, `Writer.Notice`, `LOG_*` | decl |
| `net` (override), `net/http` | `stubs-unlock` (G5) | bundled `net` plus `UnixConn` (`SyscallConn`), `Listen`, `JoinHostPort`, `Dialer.DialContext`; `Request{Method, URL, Host, Header, Body, ContentLength, TransferEncoding}`, `Header` (`Values`, `Get`, `Set`), `ResponseWriter`, `Handler`, `Server`, `SetKeepAlivesEnabled`, `ErrServerClosed`, `Client` (including `CheckRedirect`), `RoundTripper`, `Transport`, `ErrUseLastResponse`, `Do`, `NewRequestWithContext`, `Method*`, `Status*` | `Status*` constants hold the RFC 9110 values; `Header.Values` returns a slice with read access; others decl |

### 4.3 Assumption register

Each entry is the only allowed `assume` or semantic trust of its kind. Adding one requires a row here first.

| ID | Assumption | Used by | Justification |
|---|---|---|---|
| A-3 | each `surrogateEscape` match has length 2 or 6, and length 6 starts with `\u` | CKP-04 | the regex literal; `TestCLIRejectsInvalidJSON` |
| A-4 | Only explicitly authorized, sanitized outcomes may be treated as `low` at the intended sink. Raw child output and diagnostics remain potentially secret. | EXEC-04, KP-03 | The unlock API intentionally discloses authentication success or failure. Information flow from captured output to logs, errors and responses remains open. |
| A-5 | Compile-time public constants and inputs whose provenance guarantees public data may be treated as `low`. Path or argument validation alone conveys no confidentiality guarantee. | EXEC-03, EXEC-04, KP-03 | Program selection from Nix-pinned public paths is distinct from arbitrary paths or environment values supplied to a worker. |
| A-6 | `os.Root` operations do not escape the root directory | SEC-11, FS-02, STATE-06 | pkg.go.dev/os#Root; tests in C-06 |
| A-7 | opening `/proc/self/fd/N` reopens the directory held by fd `N` | SEC-11, FS-02 | proc(5); `TestRootFileOperationsUseTheNamedEntry` |
| A-8 | `Sys()` of a `FileInfo` from `os.Root`/`fs.WalkDir` on Linux is a readable non-nil `*syscall.Stat_t` (`assume` plus `inhale` of read access in `capturePolicies`) | STATE-06 (crash freedom) | pkg.go.dev/os#FileInfo and pkg.go.dev/syscall#Stat_t: on Unix the underlying data source is `*syscall.Stat_t`; `TestReplaceAuthorityPreservesLocalPolicy` |
| A-9 | The outcome of an operating-system step taken on `low` inputs is the same in both executions: `LookPath` failure, pipe creation failure, process start failure, wait status (`werr == nil`, exit-error class), exit code, context cancellation, and the constant `OS` configuration (`Escalate`, `NonInteractive`). Declared with the bodiless ghost functions `declassify` and `declassifyInt` in `internal/cmdexec` (inside `OS.run`) and in `internal/keepass` (`runLow`, `runSecretLow`: `low(err != nil) && low(res.Code)`) | EXEC-04, KP-03 | A-4: the unlock API intentionally discloses success or failure, and exit status is not secret. Captured stdout and stderr are **not** declassified. pkg.go.dev/os/exec#LookPath, #Cmd.Wait |
| A-10 | Group-listing membership of a managed entry title (`Has` result) and context cancellation are the same in both executions. Declared with `declassify` in `internal/keepass` | KP-03 | Titles are the closed set of KP-01 and public; a session exists only after the password was accepted, so the listing does not depend on the password. The listing text itself stays high |
| A-11 | A command given to `OS.Run`, `OS.RunSecret` or `OS.RunRoot` is public: `publicCommand` and `publicPrivileged` in `internal/cmdexec` (bodiless ghost) ensure the `low` facts that `Argv` requires | EXEC-04 | `Arg` has no constructor from a `secret` type (SEC-01..04) and the `Runner` interface cannot carry the `low` precondition (see EXEC-04). Lowness of the keepass argv is proven at construction and checked again at `runLow`; the link from the interface call to `OS.Run` is this assumption. Packages other than `internal/keepass` run without hyper mode, so for the commands they build the assumption rests on the `Arg` types alone |
| A-12 | `open(2)` of a block device with `O_EXCL` fails while the device is mounted, used as swap, part of an imported pool or held by a mapping, and while its partition or its whole disk is claimed that way | STO-05 | open(2): "If the block device is in use by the system (e.g., mounted), open() fails with the error EBUSY"; `bd_may_claim` in `block/bdev.c`, `swapon` in `mm/swapfile.c` (Linux 6.12 and 6.18) |

## 5. Rules for implementers

### 5.1 Allowed code changes (semantics-preserving only)

| Kind | Change | Condition |
|---|---|---|
| R1 | Rename an identifier that is a Gobra keyword (§6.1 list) | local identifiers and unexported names only |
| R2 | Replace `clear(x)` with an explicit zeroing loop helper, and `min(a, b)` with `if` | identical result |
| R3 | `for range n` → counted loop; range over variadic → index loop; `strings.SplitSeq` → `strings.Split`; range over a string → a `utf8.DecodeRune(InString)` loop, or a byte loop when the predicate is over ASCII bytes (`c < 0x20`, `'0'..'9'`) | rune decoding equals Go's range semantics (`RuneError`, width 1) |
| R4 | A local closure called directly → a named function or method; `defer func(){…}()` → `defer f(&x, …)`; a slice of closures run in order → sequential calls with the same early return | no captured variable is reassigned after the `defer` except through the passed pointers; deferred functions that write named results take a pointer to them |
| R5 | Package-level lookup map → `switch` | only when the map is never iterated (`commandNames`; not `actions`, whose keys are listed in `usage`) |
| R6 | Extract a pure decision function from inline conditions | the effects and their order are unchanged |
| R7 | Move code Gobra cannot handle (`select`, goroutines, closures handed to stdlib, generic instantiations, `exec`) into a narrowly scoped `// @ trusted` function in the same package, with its body moved verbatim | listed in §3.1 with a contract |
| R8 | Spec-only changes: `// @` annotations, ghost parameters, fields and predicates, `pure`/`decreases` on side-effect-free functions, `// +gobra` headers | erased by the Go compiler |
| R9 | Introduce named results | not in functions whose deferred code assigns results |
| R10 | Replace an embedded imported interface (`net.Listener`, `net.Conn`) with a field of the same name and explicit forwarding methods for exactly that interface's method set | same field name; value receivers where the embedding promoted to the value type; no method added beyond the interface's own |

Forbidden: changing error text, exit codes, argv, syscall flags, file modes, check order or the set of checks, exported non-ghost API, or build tags. If a property fails because of a real bug, record it as a finding and fix it in a separate behavioural change with its own test.

### 5.2 Trust discipline

- Every `// @ trusted` must be a `Must*` constructor, a wrapper listed in §3.1, or a stub. Every `assume` must have an A-n row in §4.3. Proposing a new one means adding the row in the same change, and the row needs a documentation reference.
- `inhale` statements, and any job `other` flag besides `--hyperMode`, are not allowed without a §4.3 row.
- The EXEC-04 and KP-03 jobs use `"other": ["--hyperMode", "extended"]` and verify with 0 errors on v26.09 (`internal/cmdexec`, `internal/keepass`); `scripts/gobra-check.sh` picks them up through their `gobra.json`, so CI needs no new line. Diagnosis of the earlier probe: the "control-flow obligation at the payload return" is the extended encoding's rule that a `goto` (every Go `return`, `break`, `continue`) must be reached by both executions. A return under a condition that depends on a child outcome or on a secret therefore fails: `stream`'s `switch`, the `LookPath`, pipe, start, wait and context checks in `OS.run`, `Get` on secret emptiness, and `Has` inside its listing loop. The fixes are: assign a result instead of returning in `stream`, `Get`, `Has` and `NewGroup` (R6); declare the environment-determined outcomes low (A-9, A-10, A-11); and require a `low` selector (`secretOut`, `stdin != nil`, entry, key-file presence). The "unresolved payload permissions" did not recur: `Payload`, `Lines` and `Exact` already carry `Inner().Mem()` through `Run`, and the job reports no permission error once `c.Inv()` is threaded through the builders. `internal/secret` needs no hyper job.
- Information-flow specs belong in function contracts and ghost statements only (see EXEC-04). A `low` inside a predicate or a body-carrying pure function breaks every non-hyper importer.

### 5.3 Job configuration

- **Phase 0 sets the module default** `go/gobra-mod.json` `includes` to `["verification/stubs", "verification/stubs-secret", "verification/stubs-fs", "verification/stubs-unlock", "verification/stubs-activation", "verification/stubs-exec", "."]`, resolved against `go/`. The order is required by the directory rule in §4.1. Each package's `gobra.json` is then `{}`, plus `"other"` for hyper jobs. *Probe:* a job that sets only `other` inherits the module includes.
- If a job sets `includes`, the list **replaces** the module list and resolves relative to the `gobra.json` directory. From `internal/x` or `cmd/x` it must be `["../../verification/stubs", "../../verification/stubs-secret", "../../verification/stubs-fs", "../../verification/stubs-unlock", "../../verification/stubs-activation", "../../verification/stubs-exec", "../.."]` (*probe*).
- The `internal/v2request` job enables consistency checking (`tests/test_go_tooling.py` requires it). The pinned verifier reports a missing local for the deferred close in `internal/v2apply/files.go` with consistency enabled, and the full `cmd/nas-v2` job meets parser errors in its `internal/v2spec` dependency, so neither enables it. Treat both as open until the producing code and the consuming job pass.
- The module default `assert_timeout` of 10 s bounds each solver query. `internal/secret`, `cmd/nas-setup-storage`, and `internal/setuprule` use 30 s, because slower CI runners once reported provable permissions or `sameDevices` assertions as missing. Before raising another limit, move the failing call into a function without the surrounding quantified facts.
- Jobs enable consistency checking per job with `{"check_consistency": true}` (the module default stays `false`). Enabled and passing: `internal/{backuprule,config,firewallrule,identityplan,identityrule,nassecrets,opjournalrule,oplockrule,restorerule,routerule,setupkp,setuprule,staterule,txn,unlockapi,v2policy,v2request,v2service}`. Not enabled: `internal/secret`, because the pinned verifier aborts translation with `Consistency error: Local variable … not found` at the deferred value-returning calls in `sink.go` (`defer file.Close()`, `defer zero(buf[:])`); fixing that needs a code change beyond §5.1 R4. `internal/v2apply` reports the same error at the deferred close in `files.go`, and `cmd/nas-v2` meets parser errors in its `internal/v2spec` dependency. The remaining jobs (`internal/{cmdexec,cockpitapi,hardening,hostfs,keepass,lineio,stateio,syspath}` and `cmd/*` other than `cmd/nas-v2`) were not probed.
- `cmd/nas-unlock-api`: Gobra ignores `//go:build` (*probe:* duplicate identifier), so the job sets `"only_files_with_header": true` and `policy_blackbox.go` has no `// +gobra` header. `cmd/nas-v2` and `internal/cockpitapi` also use `"only_files_with_header": true`: `cmd/nas-v2` limits verification to `comparison.go`, `cleanup.go`, and `exec_runner.go` without hitting v26.09 desugarer crashes on the full orchestration package, and `internal/cockpitapi` limits verification to `auth.go` and `ids.go` without annotating the full HTTP server/handler package. The filter also applies to every imported package except Gobra's bundled stubs (*probe:* "No files belonging to package errors"). Every stub file and every non-test Go file in each `only_files_with_header` job's transitive import closure (`cmd/nas-unlock-api`, `internal/{unlockapi,cmdexec,keepass,secret,syspath,hardening}`, `cmd/nas-v2`, and `internal/cockpitapi`) therefore starts with `// +gobra`; a new file or import in that closure needs the header too (`tests/test_go_tooling.py`). gofmt keeps the header above `//go:build`. The `input_files` job key is not an alternative: it conflicts with the module `project_root`, and without one, v26.09 config mode drops it and aborts.

### 5.4 Gobra v26.09 facts (probe-verified)

| Supported | Not supported or needs work |
|---|---|
| `defer` of a named call; type switch; `x.(T)` with ok; struct embedding of a same-package interface; goroutine on a named function; labelled `break`; range over a map or slice with invariants; index loop over a variadic; `package main`; nested import paths (`golang.org/x/sys/unix`); closures with an explicit spec (`func /*@ f @*/ … ` and `fail(x) /*@ as f @*/`); hyper mode through the job `other` key | generics syntax (parse error); `min` and `clear` (unknown identifier); `for range n`; range over a string; range over a variadic param; calling a closure without a spec; a `defer func(){…}` capturing a non-shared variable ("not addressable"); `select` (crashes during desugaring); range over func iterators; package-level map or slice reads without a `pkgInvariant` permission; global initialisers calling functions without `decreases`; struct embedding of an imported type (translation error that fails every importer); `decreases _` on interface methods; `only_files_with_header` exempting imports; `defer f(x)` where `f` returns a value ("Consistency error: Local variable … not found"; the module sets `check_consistency: false`, and deferred preconditions are still checked); a named function type or a function-typed parameter in a stub (encoding crash for every importer; declare the type as an alias, `type WalkDirFunc = func(…) error`, and `fs.WalkDir` takes `fn any`); forwarding a variadic `args ...any` to another variadic ("not a slice type"); ranging over a composite literal (bind it to a local first); an inline `/*@ … @*/` expression after a comma (gofmt moves the comment before the comma); a deferred-call precondition that is not given back (`ensures acc(err)`) blocks the named-result write-back; reading an imported package variable such as `os.Args` (each read is a fresh value; `os.ArgsMem()` only grants element access); package-level initialisers calling functions without `// @ mayInit` ("Function called from 'mayInit' context is not 'mayInit'"); function literals in package-level variable initialisers (crash in `functionLitProxyD`; name the function and assign it instead, see `oplock.flock`); a defined type with a function underlying type used as a struct field (translation crash; use a type alias, e.g. `type Runner = func(…)`, see `cockpitapi.Runner`); structs holding `float64`-typed fields (or fields whose function signatures mention `float64`) encoded as shared values ("cannot stringify type float64°"; `Float64T` has no `serializeType` case — keep floats out of structs; `json.Number` round-trips wire format unchanged); an untyped `nil, nil` return pair in a function with ghost returns (fails the surrounding postcondition; return typed nils); `integer` is a keyword (renamed in `internal/setupconfig`) |

### 5.5 Evidence per requirement

- **Mutation check:** after the proof passes, make one minimal code change that violates the property, such as dropping a check, flipping a comparison or swapping a flag. Confirm Gobra reports an error at or for that requirement, then revert. Record the result in §8 under your group as `ID | mutation | reported error (file:line, message)`.
- **Dependencies and reachability:** record the supplying contracts, the assumptions and the production effect that consumes each guarantee. A provisional supplier permits development but does not qualify a consumer. Test that valid inputs reach the effect and invalid inputs cannot reach it, including through alternate dispatch paths. Record the checked commit, verifier image digest and result, including timeouts and unsupported encodings.
- **Automated V2 controls:** `scripts/gobra-check.sh --check-negative` verifies an untouched snapshot before checking each independent mutation using the same job and module configuration. Each mutation must fail on its expected assertion.
- Go stays `gofmt -l`-clean, `go vet ./...` clean and `go test ./...` green. Use the VM path in [AGENTS.md](../../AGENTS.md) or CI for Nix checks. Run `./scripts/preflight.sh`.
- Annotations follow the comment policy: `// @` specs are machine directives. Add no narrative comments.
- The refactors are Go behaviour-preserving code changes, so the next `VERSION` bump applies once at integration, per AGENTS.md packaging. Groups do not edit `VERSION`.

## 6. Work split

### 6.1 Phase 0 (one agent, before parallel work)

1. **Keyword renames (R1)**. Any collision is a parse error that breaks every importer (*probe*). Locations: `hostfs.go` `before`; `secret/sink.go` and `secret/verifier.go` `in`; `lineio.go` `old`; `v2apply/bundle.go` `apply`, `old`; `stateio/authority.go` `exists`; `setupkp.go` `exists`; `nassecrets/activate.go` `get`, `rel`; `cmd/nas-keepass-setup` `in`; `cmd/nas-zfs` `get`, `in`; `cmd/nas-cockpit-api` `in`, `match`; `cmd/nas-setup-storage` `apply`, `seq`; `internal/setupconfig` `integer` (renamed to `integerValue`). Full keyword list: `acc adt apply as assert asserting assume atomic axiom before by contra critical decreases dict domain dup elem ensures exclusive exhale exists fold forall friendPkg get ghost gpointer implements importRequires in inhale intersection invariant isComparable let low lowContext match mayInit mset noPerm none old opaque openDupPkgInv opensInvariants option outline pkgInvariant pred predicate preserves proof pure refute rel requires reveal seq set setminus share shared some subset trusted typeOf unfold unfolding union with writePerm`.
2. `syspath.Must*` terminate without trust: their only trusted step is `refuse`.
3. Create every stub root and, per §4.2, every stub package with **declarations for all identifiers that appear in any package's signatures, struct fields or globals**, plus all functions called from verified bodies. Contracts may be left to the owners.
4. Set the module includes (§5.3), and add a `gobra.json` to every package in §3.1, plus the `nas-unlock-api` headers on its import closure.
5. Exit criterion: `scripts/gobra-check.sh` reports no error located in another package or in a stub for any job. Errors inside a job's own bodies (unsupported constructs, failed proofs) are expected.

### 6.2 Groups

| Group | Packages (exclusive edit rights) | Stub root (exclusive) | Requirements |
|---|---|---|---|
| G1 `secret` | `internal/secret`, `internal/lineio`, `internal/hardening` | `go/verification/stubs-secret/` | SEC-*, LINE-*, HARD-* |
| G2 `exec` | `internal/syspath`, `internal/cmdexec`, `internal/keepass`, `internal/config`, `cmd/nas-zfs`, `cmd/nas-setup-storage` | `go/verification/stubs/` (common) and `go/verification/stubs-exec/` | PATH-*, EXEC-*, KP-*, CFG-*, ZFS-*, STO-* |
| G3 `fs` | `internal/hostfs`, `internal/txn`, `internal/stateio`, `internal/v2apply`, `internal/v2request`, `cmd/nas-v2`, `internal/oplockrule`, `internal/opjournalrule`, `internal/restorerule`, `internal/v2policy`, `internal/v2service`, `internal/staterule`, `internal/backuprule`, `internal/firewallrule`, `internal/routerule` | `go/verification/stubs-fs/` | FS-*, TXN-*, STATE-*, V2-*, OP-*, V2P-*, BKP-*, FW-*, RT-* |
| G4 `activation` | `internal/nassecrets`, `cmd/nas-secrets` | `go/verification/stubs-activation/` | ACT-* |
| G5 `unlock` | `internal/unlockapi`, `internal/cockpitapi`, `cmd/nas-unlock-api`, `cmd/nas-cockpit-api`, `internal/setupkp`, `internal/setuprule`, `internal/identityrule`, `internal/identityplan`, `cmd/nas-keepass-setup` | `go/verification/stubs-unlock/` | UNL-*, CKP-*, SKP-*, SET-*, IDN-* |

### 6.3 Cross-group dependencies

| Consumer | Imports from | Needs (spec) |
|---|---|---|
| G2 `cmdexec`, `keepass` | G1 `secret` | `Payload`/`Holder` predicates, `Lines` spec (SEC-04), `KeePassPassword.Destroy` |
| G2 `nas-zfs`, `nas-setup-storage` | G1 `lineio`, `hardening`, `secret`; G4 `nassecrets` | HARD-02 token; `App.ReadZFSKey` postcondition (64-hex key) |
| G3 `hostfs`, `txn` | G2 `syspath`, `cmdexec` | PATH-01/05 (pure `Overlaps`), `Must*` termination, `Runner.RunRoot` and `Privileged.Argv` specs |
| G4 `nassecrets`, `nas-secrets` | G1, G2 (`cmdexec`, `keepass`, `config`, `syspath`), G3 (`txn`, `hostfs`) | TXN-02 tokens and phase specs, KP-02/05, CFG-01, FS-02, HARD-02 |
| G5 `unlockapi`, `setupkp`, cmds | G1, G2 (`cmdexec`, `keepass` constant, `syspath`), G3 (`hostfs`) | EXEC-01, FS-04, HARD-02, SEC-06/07 |

Coordination rules:

- **Contract first.** Each group's first milestone publishes specs for its exported functions consumed in §6.3. Until a body is proven, it may carry a temporary `// @ trusted`, tracked as open in that group's §8 list; acceptance requires none to remain.
- After that milestone, exported preconditions may only be weakened and postconditions only strengthened without asking dependents. Any other change is agreed with the consuming groups first.
- **Keep every file parseable and type-correct at all times.** Importers parse your declarations, so a syntax or type error in your package fails their jobs. Before saving a stub or an exported signature change, run Gobra on your package and on one importing job.
- Stub edits by non-owners are not allowed. Request them from the owner (§6.2). Adding a missing declaration does not break anyone. A new precondition on a stub function needs agreement from every group whose packages call it (`grep -r`).
- Suggested order: G1 and G2 publish contracts first, then G3, then G5, then G4. All groups start at once after Phase 0, and G4 begins with SetupMode/RuntimeMode and table properties (ACT-01, 02, 04, 05) that need no foreign specs.
- During development, run Gobra on single packages (command in [testing.md](testing.md#gobra-verification)). Run the full script before handing off.

## 7. Acceptance criteria

1. `./scripts/gobra-check.sh` exits 0, and every tier A/B package in §3.1 has a `gobra.json`. A package that is not listed has no job.
2. Every requirement in §2 is proven, or is explicitly downgraded in this document with its reason and covering test (moved to §3.2). No temporary `trusted` remains.
3. Every `trusted` and `assume` in `go/` maps to §3.1, §4.2 or §4.3.
4. §8 holds a mutation record for every requirement in §2 that a verified postcondition, assertion or precondition states; each other requirement is listed in §8.11 with the reason it has no negative control and its covering evidence. `scripts/gobra-check.sh` additionally fails when a verified file with a `// @ ensures` has no mutation.
5. `gofmt -l go` is empty; `go vet ./...` and `go test ./...` pass, including `TestTypestateRejectsMisuseAtCompileTime`; `./scripts/preflight.sh` and `python3 -m unittest discover -s tests -p 'test_*.py'` pass.
6. [testing.md](testing.md) and [code-map.md](code-map.md) reflect the stub roots and job conventions; [dependencies.md](dependencies.md) records the hyper-mode and keyword constraints.

### 7.1 Open effect-boundary work

| Boundary | Required evidence |
|---|---|
| Subprocess execution and filesystem stubs | Bind executable, argv, stdin and authorized environment through the actual start call. Bind descriptor ownership to the live descriptor and nonreplacement to the specific source and destination. Keep process and kernel behavior under native tests. |
| V2 policy compilation and projection | Closed for the security decisions of `v2spec` by V2P-01..12 (`v2policy`, `v2service`). Still open: the projections that turn a compiled document into systemd, Quadlet, network and Caddy output keep their own proofs (`routerule`, `firewallrule`, `cmd/nas-v2`). Unverified inside `v2spec`: the dependency cycle check (Kahn's algorithm over maps; a proof needs a topological order as witness), symlink resolution of host paths, percent-decoding and case folding of route paths, the listener conflict map, JSON schema validation and the capability platform check. The compiler does not forbid two storage resources, or two mounts of one service, whose paths nest or overlap; only identical mount targets and identical route paths conflict. |
| Generation selection and rollback | Bind lock, revision, candidate and rollback command to the same transaction. Demonstrate candidate validation and sealing before selection, durable claim before rollback execution, and absent-record recovery only from the authorized entry point. Keep crash and sync-failure behavior under fault tests. |
| First-start storage | SET-02 and STO-02 bind approval and recheck. Still open: a proof that `nassetup` passes freshly captured identities to `Approve` and keeps recovery state when work is incomplete (`storage_test.go`, `firstrun_test.go`). |
| Identity reconciliation | Closed by IDN-09..13: `identityplan` (verified) issues single-use approvals from the IDN-01..08 decisions, one per reading, and the `identity` HTTP clients' mutating methods accept only those. Still open: Gobra cannot translate `identity`, so that every reading is minted right after its own fresh reads, and that the launcher and automation approvals (fixed names only) follow live state, rest on `freshness_test.go` and `approval_test.go`; the window between a read and its request has no etag; journal and state-file writes are not HTTP requests and are not covered. |

## 8. Mutation evidence

Each group edits only its own subsection. Format: `ID | mutation | reported error`. Rows named `cmd/nas-v2 helper (no register ID)` are controls for helpers in `cmd/nas-v2` that §2 does not name; they are not requirements.

### 8.1 G1 `secret`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-HARD-01, core limit | Set the soft core limit to one | Cannot fold `dumpsDisabled` because `unix.CoreLimitZero()` is unavailable. |
| GOBRA-HARD-01, dumpability | Set `PR_SET_DUMPABLE` to one | Cannot fold `dumpsDisabled` because `unix.ProcessNotDumpable()` is unavailable. |
| GOBRA-LINE-02, trailing input | Return success for a successful byte read | The EOF-equivalence postcondition fails in `requireEOF`. |
| GOBRA-LINE-03, nonempty result | Allow an empty line to reach the successful return | The result-length postcondition fails in `PlainLine`. |
| GOBRA-SEC-01, redaction | `String` returns `""` instead of `Redacted` | Postcondition might not hold: `res == Redacted`. Checked by `--check-negative`. |
| GOBRA-SEC-02, trim | `TrimTrailingNewlines` loop tests `'x'` instead of `'\n'` | Postcondition might not hold: no trailing `\n`. Checked by `--check-negative`. |
| GOBRA-SEC-03, atom alphabet | Accept a space in `atomByte` | Postcondition might not hold: `res == atomSpec(c)`. Checked by `--check-negative`. |
| GOBRA-SEC-03, hex length | `len(b) > digits` instead of `!=` in `NewHexKey` | Postcondition might not hold: `len(s.View()) == digits`. Checked by `--check-negative`. |
| GOBRA-SEC-06, strength floor | Floor lowered by one character | Postcondition might not hold: `RuneCountSpec() >= KeePassMinLength`. Checked by `--check-negative`. |
| GOBRA-SEC-06, length bound | `RuneCount` bound raised by one | Postcondition might not hold: `RuneCountSpec() <= MaxLineRunes`. Checked by `--check-negative`. |
| GOBRA-SEC-05, line bound | Buffer limit raised by one byte in `ReadLine` | Loop invariant might not be preserved: `len(buf) <= maxRunes*utf8.UTFMax`. Checked by `--check-negative`. |
| GOBRA-SEC-05, NUL rejection | NUL check removed in `ReadLine` | Loop invariant might not be preserved: `buf[i] != 0`. Checked by `--check-negative`. |
| GOBRA-SEC-12, output buffer | `Collector.Wipe` leaves the bytes | Postcondition might not hold: `c.wiped()`. Checked by `--check-negative`. |
| GOBRA-SEC-13, line split | Split at `x` instead of the newline | Precondition of call `splitLine(…)` might not hold: `v[at] == '\n'`. Checked by `--check-negative`. |
| GOBRA-SEC-07, JSON escape | `appendEscaped` copies `"` unescaped | Assert might fail: `escaped(value0[:i+1]) == done ++ seq[byte]{ c }`. Checked by `--check-negative`. |
| GOBRA-SEC-07, second login record | `LoginLine` accepts any password | Postcondition might not hold: `(err == nil) == password.TextSpec()`. Checked by `--check-negative`. |
| GOBRA-SEC-08, salt length | 8-byte salt instead of 16 | Postcondition might not hold: `len(res.Salt) == 32`. Checked by `--check-negative`. |
| GOBRA-SEC-08, bound names | `writeInputs` skips the username | Loop invariant might not be preserved: `h.Written() == prefix ++ accountFields(accounts0[:i], all)`. Checked by `--check-negative`. |
| GOBRA-SEC-06, administrator password | Ignore the comparison with the administrator password | Postcondition might not hold: `!bytes.EqualFoldSpec(…)`. Checked by `--check-negative`. |
| GOBRA-SEC-10, staged key | `O_NOFOLLOW` dropped from `ReadStagedZFSKey` | Assert might fail: `unix.OpenFlags(fd) == …`. Checked by `--check-negative`. |
| GOBRA-SEC-14, fingerprint length | `Fingerprint` encodes 31 of the 32 digest bytes | Postcondition might not hold: `len(res) == 64`. Checked by `--check-negative`. |
| GOBRA-SEC-14, digest evidence | `Argon2idPHC` returns a zero `PHC` | Postcondition might not hold: `res.Inner().Mem()`. Checked by `--check-negative`. |
| GOBRA-SEC-04, line terminator | `Lines` ends each line with `\r` | Loop invariant might not be preserved: `seq(out) == linesView(seq(hs)[:i], all)`. Checked by `--check-negative`. |
| GOBRA-SEC-09, wiped disclosure | `DiscloseToStdout` leaves its buffer unzeroed | Assert might fail: `forall i … out[i] == 0`. Checked by `--check-negative`. |
| GOBRA-SEC-11, no-follow read | `InstallPrivateFile` opens its source without `O_NOFOLLOW` | Assert might fail: `unix.OpenFlags(fd) == …`. Checked by `--check-negative`. |
| GOBRA-SEC-11, staging directory mode | `PublishRecoveryKey` skips the `0700` mode check | Assert might fail: `stat.Mode&0o777 == 0o700`. Checked by `--check-negative`. |
| GOBRA-LINE-01, byte cleared | `Stdin.ReadByte` leaves the byte it read in `one` | Fold might fail: `s.one[0] == 0`. Checked by `--check-negative`. |

### 8.2 G2 `exec`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-PATH-01/03, rooted path | Accept a path without a leading `/` | Postcondition might not hold: `res.IsClean()`. Checked by `--check-negative`. |
| GOBRA-PATH-01, clean components | Skip the component check in `NewAbs` | Postcondition might not hold: `res.IsClean()`. Checked by `--check-negative`. |
| GOBRA-PATH-01, control characters | `isControl` accepts DEL | Postcondition might not hold: `res == ControlSpec(c)`. Checked by `--check-negative`. |
| GOBRA-PATH-01, dot components | `StartsComponent` accepts `.` and `..` | Postcondition might not hold: `res == ComponentSpec(s, i)`. Checked by `--check-negative`. |
| GOBRA-PATH-02, single component | Accept `/` in `NewName` | Loop invariant might not be preserved: `s[j] != '/'`. Checked by `--check-negative`. |
| GOBRA-PATH-04, account start | Drop the leading-letter check in `validAccountName` | Postcondition might not hold: `res == AccountSpec(s)`. Checked by `--check-negative`. |
| GOBRA-PATH-04, unit option prefix | Accept a leading `-` in `validUnitName` | Postcondition might not hold: `res == UnitSpec(s)`. Checked by `--check-negative`. |
| GOBRA-PATH-04, target suffix | Drop `strings.HasSuffix(s, ".target")` check in `NewTarget` | Postcondition might not hold: `strings.HasSuffix(s, ".target")`. Checked by `--check-negative`. |
| GOBRA-PATH-06, relative start | Drop the first-component check in `NewRel` | Postcondition might not hold: `res.String() == s && res.IsValid()`. Checked by `--check-negative`. |
| GOBRA-PATH-05, overlap symmetry | Drop `strings.HasPrefix(b.p, a.p+"/")` branch in `Abs.Overlaps` | Postcondition might not hold: `a.Overlaps(b) == b.Overlaps(a)`. Checked by `--check-negative`. |
| GOBRA-CFG-01, URL userinfo | Drop the `u.User != nil` rejection | Postcondition might not hold: `User == nil`. Checked by `--check-negative`. |
| GOBRA-CFG-01, URL scheme | Accept `https` instead of `http` | Postcondition might not hold: `Scheme == "http"`. Checked by `--check-negative`. |
| GOBRA-CFG-01, path fields | `abs` ignores the `NewAbs` error | Postcondition might not hold: `res.IsClean()`. Checked by `--check-negative`. |
| GOBRA-CFG-01, email quotes | `newEmail` accepts quotes | Loop invariant might not be preserved: `emailByteSpec(s[j])`. Checked by `--check-negative`. |
| GOBRA-STO-01, ashift bound | Drop the upper bound in `plan.validate` | Postcondition might not hold: `p.Ashift <= 16`. Checked by `--check-negative`. |
| GOBRA-STO-05, exclusive open | Drop `O_EXCL` from the device open | Precondition of `attest` might not hold: `unix.OpenFlags(fd) == …`. Checked by `--check-negative`. |
| GOBRA-STO-05, identity | Skip the comparison with the reviewed identity | Precondition of `attest` might not hold: `observed == disk`. Checked by `--check-negative`. |
| GOBRA-STO-05, read-only device | Ignore the `ro` attribute | Precondition of `attest` might not hold: `writable`. Checked by `--check-negative`. |
| GOBRA-STO-02, check before create | Remove the `verify` before `zpool create` | Precondition of call might not hold: permission to `Checked(disks)`. Checked by `--check-negative`. |
| GOBRA-STO-02, check before wipe | Remove the `verify` before each `wipefs` | Precondition of call might not hold: permission to `Checked(disks)`. Checked by `--check-negative`. |
| GOBRA-ZFS-01, dataset | Validate only the pool | Postcondition might not hold: `len(s.Dataset) <= 255`. Checked by `--check-negative`. |
| GOBRA-ZFS-01, property option prefix | Drop the leading-letter check in `validProperty` | Postcondition might not hold: `'a' <= s[0]`. Checked by `--check-negative`. |
| GOBRA-ZFS-04, fingerprint before load | Skip the fingerprint comparison in `unlock` | Assert might fail: `stored == fingerprint`. Checked by `--check-negative`. |
| GOBRA-ZFS-06, fingerprint before export | Skip the fingerprint comparison in `export` | Assert might fail: `fingerprint == stored`. Checked by `--check-negative`. |
| GOBRA-EXEC-01, argv program | `Command.Argv` renders an empty program name | Loop invariant might not be established: `out[0] == string(c.prog)` (`cmdexec.go:329`). Checked by `--check-negative`. |
| GOBRA-EXEC-03, sudo prompt | `InstallSecret` runs `sudo` without `-n` while a payload is attached | Precondition of call `r.run(…)` might not hold: `argv[1] == "-n"`. Checked by `--check-negative`. |
| GOBRA-EXEC-04, argv lowness | `OS.Run` no longer assumes its command is public (`publicCommand` removed) | Precondition of call `c.Argv()` might not hold: `low(…)`. Checked by `--check-negative`. |
| GOBRA-EXEC-05, secret stdout | `run` keeps stdout for every command | Postcondition might not hold: `secretOut ==> res.Stdout == nil`. Checked by `--check-negative`. |
| GOBRA-KP-01, entry title | `Entry.Key` returns the bootstrap-token title for the secret-key entry | Postcondition might not hold: `res == e.KeySpec()`. Checked by `--check-negative`. |
| GOBRA-KP-02, unlocked session | `Unlock` returns a session although `db-info` failed | Assert might fail: `res.OK()`. Checked by `--check-negative`. |
| GOBRA-KP-03, secret-derived argument | A `mkdir` argument derived from the listing output (`len(lsRes.Stdout)`) | Precondition of call `s.cli(…)` might not hold: `low(extra[i].ArgValue())`. Checked by `--check-negative`. |
| GOBRA-KP-04, group address | `NewGroup` stores an empty name | Postcondition might not hold: `res.ArgValue() == s`. Checked by `--check-negative`. |
| GOBRA-STO-04, plan numbers | `number` drops the upper bound | Postcondition might not hold: `res <= limit`. Checked by `--check-negative`. |
| GOBRA-ZFS-02, export argument count | `run` stops counting the export arguments | Call might fail: permission to `args[0]` might not suffice. Checked by `--check-negative`. |
| GOBRA-ZFS-03, creation result | `bootstrap` reports `created == false` after a successful create | Postcondition might not hold: `err == nil ==> created`. Checked by `--check-negative`. |
| GOBRA-ZFS-03, cleanup verdict | `cleanupCreate` returns nil for a failed creation | Postcondition might not hold: `cause != nil ==> err != nil`. Checked by `--check-negative`. |
| GOBRA-ZFS-05, retry bound | `retryZFS` gives up at attempt 121 | Loop invariant might not be preserved: `attempt <= 120`. Checked by `--check-negative`. |

### 8.3 G3 `fs`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-FS-02, existing directory | `O_NOFOLLOW` dropped from `MkdirExisting` | Assert might fail: `unix.OpenFlags(dir) == …`. Checked by `--check-negative`. |
| GOBRA-FS-01, directory walk | Omit `O_NOFOLLOW` / `O_DIRECTORY` flags on `unix.Openat` in `openDir` (`unix.O_PATH` only) | Loop invariant might not be preserved: `unix.OpenFlags(fd) == directoryFlags`. Checked by `--check-negative`. |
| GOBRA-FS-02, parent guard | Drop `!p.IsRoot()` rejection from `openParent` | Postcondition might not hold: `!p.IsRoot()`. Checked by `--check-negative`. |
| GOBRA-FS-03, non-replacing swap | Return `nil` directly from `MoveNoReplace` without calling `move` / `Renameat2(RENAME_NOREPLACE)` | Postcondition might not hold: permission to `unix.NonReplacing()` might not suffice. Checked by `--check-negative`. |
| GOBRA-FS-04, KDBX move-aside | Bypass `S_IFREG` check in `linkThenUnlink` | Assert might fail: `initial.Mode&unix.S_IFMT == unix.S_IFREG`. Checked by `--check-negative`. |
| GOBRA-FS-02, move destination | `move` accepts an empty or root destination | Precondition of call `dst.Dir()` might not hold: `a.IsClean()`. Checked by `--check-negative`. |
| GOBRA-V2-01, unpublished removals | `entriesFor` drops `req.Unpublished && len(req.Remove) > 0` | Postcondition might not hold: `!(req.Unpublished && len(req.Remove) > 0)` (`bundle.go:219`). Checked by `--check-negative`. |
| GOBRA-V2-01, permission mode mask | `checkBundleFile` ignores non-permission bits in `file.Mode` | Postcondition might not hold: `file.Mode == file.Mode.Perm()` (`bundle.go:206`). Checked by `--check-negative`. |
| GOBRA-V2-01/03, root filesystem candidate | `checkRootCandidate` accepts `"/"` as an output root | Postcondition might not hold: `res != "/"` (`roots.go:28`). Checked by `--check-negative`. |
| GOBRA-V2-01/03, local path confinement | `roots.locate` drops `!filepath.IsLocal` | Postcondition might not hold: `relative[0] != '/'` (`roots.go:170`). Checked by `--check-negative`. |
| GOBRA-V2-03, unpublished staging | `entry.stage` skips existing-destination check when unpublished | Assert might fail: `!unpublished` (`bundle.go:295`). Checked by `--check-negative`. |
| GOBRA-V2-03, unpublished install action | `entry.install` ignores `unpublished` in `SelectInstallOperation` | Postcondition might not hold: `!(unpublished && e.remove)` (`bundle.go:318`). Checked by `--check-negative`. |
| GOBRA-V2-04, negative storage gid | `PrepareStorageIn` accepts `gid < 0` in strict mode | Assert might fail: `!strict \|\| gid >= 0` (`files.go:153`). Checked by `--check-negative`. |
| cmd/nas-v2 helper (no register ID), comparison order | `compareInt` returns `0` when `a < b` | Postcondition might not hold: `a < b ==> result == -1` (`comparison.go:23`). Checked by `--check-negative`. |
| cmd/nas-v2 helper (no register ID), tie breaking | `firstComparison` ignores positive nonzero comparisons | Loop invariant might not be preserved: `order[j] == 0` (`comparison.go:39`). Checked by `--check-negative`. |
| cmd/nas-v2 helper (no register ID), output prefix bound | `outputPrefix` returns `size` instead of `available` | Postcondition might not hold: `0 < available && available < size ==> n == available` (`comparison.go:87`). Checked by `--check-negative`. |
| cmd/nas-v2 helper (no register ID), cleanup error join | `closeInto` overwrites `*result` instead of joining it | Postcondition might not hold: `*result == nil ==> old(*result) == nil` (`cleanup.go:13`). Checked by `--check-negative`. |
| cmd/nas-v2 helper (no register ID), exec root binary | `execDescriptor.validate` skips `binary.IsRoot()` | Postcondition might not hold: `d.Command[0] != "/"` (`exec_runner.go:61`). Checked by `--check-negative`. |
| cmd/nas-v2 helper (no register ID), exec workdir validation | `execDescriptor.validate` skips `WorkingDirectory` validation | Postcondition might not hold: `syspath.CleanSpec(*d.WorkingDirectory)` (`exec_runner.go:63`). Checked by `--check-negative`. |
| GOBRA-V2-05, desired-state snapshot | Accept a nonempty compiled digest when the observed digest differs | The equality postcondition fails. Checked by `--check-negative`. |
| GOBRA-V2-06, traversal budget | Admit a node without decrementing the remaining budget | Postcondition might not hold, `decision == NodeAccepted ==> next == remaining-1`. |
| GOBRA-V2-07, Cockpit route | Omit the admin capability comparison from the authorization gate | Postcondition might not hold at `go/internal/v2request/cockpit.go:10`. |
| GOBRA-V2-08, firewall ownership | Drop the `name[2] != '2'` test, so the `nv2` prefix is not checked in full | Postcondition might not hold: `owned ==> len(name) == 16 && …`. Checked by `--check-negative`. |
| GOBRA-V2-09, Authentik blueprint ownership | Drop the hyphen check from the owned slug prefix | Gobra rejects the postcondition at `go/internal/v2request/blueprint.go:5`. |
| GOBRA-V2-10, directive values | `SafeDirectiveValue` returns `false` after a clean scan | Postcondition might not hold: `(forall … value[i] != 13) ==> safe`. Checked by `--check-negative`. |
| GOBRA-V2-11, session instances | Increase the accepted instance length from 48 to 49 bytes | Gobra rejects the length postcondition. |
| GOBRA-V2-12, unpublished install selection | Select rename for an unpublished file | Gobra rejects the unpublished install postcondition. |
| GOBRA-V2-13, systemctl unit arguments | Remove the leading hyphen check | Gobra rejects the operand postcondition. |
| GOBRA-V2-14, rollback claim | Accept every armed command | Gobra rejects the command-match postcondition. |
| GOBRA-V2-14, execution after persistence | Permit execution after claiming without successful persistence | The execution admission postcondition fails. Checked by `--check-negative`. |
| GOBRA-STATE-04, member name | `Member` skips `ValidMemberName` | Postcondition might not hold: `err == nil ==> syspath.RelSpec(name) && …`. Checked by `--check-negative`. |
| GOBRA-STATE-04, duplicate member | `Member` skips the duplicate check | Postcondition might not hold: `… && !old(e.Seen(name))`. Checked by `--check-negative`. |
| GOBRA-STATE-04, negative size | `Member` accepts `size < 0` | Precondition of call `finishFile(…)` might not hold: `0 <= size`. Checked by `--check-negative`. |
| GOBRA-STATE-03, signature | Ignore `hmac.Equal` | Assert might fail: `hmac.Equal(sum, expected)`. Checked by `--check-negative`. |
| GOBRA-STATE-03, key length | Accept a key shorter than 64 digits | Assert might fail: `64 <= len(raw) && …`. Checked by `--check-negative`. |
| GOBRA-STATE-04, name length | `ValidMemberName` skips the length check | Postcondition might not hold: `len(s) <= MaxMemberNameBytes`. Checked by `--check-negative`. |
| GOBRA-STATE-04, clean path | `ValidMemberName` skips `NewRel` | Postcondition might not hold: `syspath.RelSpec(s)`. Checked by `--check-negative`. |
| GOBRA-STATE-08, hex digits | `LowerHex` refuses `a`–`f` | Postcondition might not hold: `res == (len(s) == n && …)`. Checked by `--check-negative`. |
| GOBRA-STATE-08, authority name | Drop the leading-letter check | Postcondition might not hold: `'a' <= s[0] && …`. Checked by `--check-negative`. |
| GOBRA-STATE-07, size total | `Admit` drops the limit check | Postcondition might not hold: `ok == (0 <= size && size <= limit-total)`. Checked by `--check-negative`. |
| GOBRA-STATE-07, restore space | Saturate only above `4*MaxArchiveBytes` | Assert might fail: `expanded+3*bundle <= 4*MaxArchiveBytes`. Checked by `--check-negative`. |
| GOBRA-STATE-07, block count | Round the block count down | Postcondition might not hold: `res*blockSize >= required`. Checked by `--check-negative`. |
| GOBRA-BKP-01, pool path | Ignore `underPool` | Postcondition might not hold: `underPool ==> res == SamePool`. Checked by `--check-negative`. |
| GOBRA-BKP-01, pool mount | Ignore a ZFS mount from the pool | Postcondition might not hold: `… zfsOnPool ==> res == SamePool`. Checked by `--check-negative`. |
| GOBRA-BKP-01, component boundary | `Under` accepts `/tankfoo` below `/tank` | Postcondition might not hold: `res == UnderSpec(p, root)`. Checked by `--check-negative`. |
| GOBRA-BKP-02, escape bounds | Decode `\ooo` with only two bytes left | Precondition of call might not hold (index `field[i+3]`). Checked by `--check-negative`. |
| GOBRA-BKP-03, readiness | Accept every location but `Invalid` | Postcondition might not hold: `res == (l == Network \|\| l == OffPool \|\| l == SystemDisk)`. Checked by `--check-negative`. |
| GOBRA-TXN-05, incomplete rollback | Report the primary status instead of 125 | Postcondition might not hold: `!res.Complete ==> res.Status == ExitManualRecovery`. Checked by `--check-negative`. |
| GOBRA-TXN-05, success without commit | Skip the `primary == 0` branch | Postcondition might not hold: `primary == 0 ==> res.Status == ExitManualRecovery`. Checked by `--check-negative`. |
| GOBRA-TXN-06, rollback after commit | Drop the `c.commit` refusal in `rollback` | Precondition of call `rollbackPreSwap` might not hold: `!c.commit`. Checked by `--check-negative`. |
| GOBRA-TXN-01, disjoint plan | Accept overlapping root and stage | Postcondition might not hold: `!root.Overlaps(stage)`. Checked by `--check-negative`. |
| GOBRA-TXN-01, non-root plan | Accept `/` as a plan path | Loop invariant might not be preserved: `paths[j].IsClean() && !paths[j].IsRoot()`. Checked by `--check-negative`. |
| GOBRA-FW-01, management set | Drop UDP 5353 from `Management` | Postcondition might not hold: `res == ManagementSpec(port, protocol)`. Checked by `--check-negative`. |
| GOBRA-FW-01, range claim | Drop TCP 22 from `ClaimsManagement` | Postcondition might not hold: `res == ClaimsSpec(first, last, protocol)`. Checked by `--check-negative`. |
| GOBRA-FW-02, port bound | Let `parseNumber` accept 65536 | Loop invariant might not be preserved: `value <= maxPort`. Checked by `--check-negative`. |
| GOBRA-FW-03, admin precedence | Drop the priority check from `AdmitAdmin` | Postcondition might not hold: `p.Priority == AdminPriority`. Checked by `--check-negative`. |
| GOBRA-FW-03, admin ports | Compare only the first port of the mDNS entry | Postcondition might not hold: `ports[4] == managementAt(4)`. Checked by `--check-negative`. |
| GOBRA-FW-03, other precedence | Let another policy share priority -300 | Postcondition might not hold: `p.Priority > AdminPriority`. Checked by `--check-negative`. |
| GOBRA-FW-03, LAN ingress | Accept a host policy from any zone | Postcondition might not hold: `p.Ingress == lan`. Checked by `--check-negative`. |
| GOBRA-TXN-08, member list | `parseConsistsOf` returns the members read so far when one is invalid | Postcondition might not hold: `err != nil ==> res == nil`. Checked by `--check-negative`. |
| GOBRA-TXN-02, commit evidence | `Commit` reports `PhaseCommitCleanupFailed` after a clean commit | Postcondition might not hold: `cleanup == nil ==> res.Phase() == PhaseCommitted`. Checked by `--check-negative`. |
| GOBRA-TXN-03, stop before move | `Swap` skips the `PhaseStopped` step before moving the live tree | Assert might fail: `c.phase == PhaseStopped`. Checked by `--check-negative`. |
| GOBRA-TXN-07, stable observation | `observeTarget` ignores a queued job | Assert might fail: `job == ""`. Checked by `--check-negative`. |
| GOBRA-TXN-04, unknown prior state | `rollbackPostSwap` proceeds when the prior state is unknown | Assert might fail: `c.prior != priorUnknown`. Checked by `--check-negative`. |
| GOBRA-TXN-04, unconfirmed stop | `rollbackPostSwap` skips the stop | Assert might fail: `c.stopConfirmed()`. Checked by `--check-negative`. |
| GOBRA-STATE-05, policy capture | `capturePolicies` uses the item list after a listing error | Assignment might fail: permission to invariant `acc(policies)`. Checked by `--check-negative`. |
| GOBRA-V2-15, header placeholders | `SafeHeaderValue` accepts every `{` | Loop invariant might not be preserved: `RequestPlaceholderAt(value, j)`. Checked by `--check-negative`. |
| GOBRA-FW-03, admin ingress | Let the management policy name any ingress zone | Postcondition might not hold: `p.Ingress == lan`. Checked by `--check-negative`. |
| GOBRA-FW-03, admin rich rules | Let the management policy carry rich rules | Postcondition might not hold: `richRules == 0`. Checked by `--check-negative`. |
| GOBRA-FW-05, sensitive set | Drop UDP 5353 from `ClaimsSensitive` | Postcondition might not hold: `res == SensitiveSpec(first, last, protocol)`. Checked by `--check-negative`. |
| GOBRA-FW-05, isolated reach | Let a V2 zone reach SSH on the host | Assert might fail: `hostSafe(p.Ingress, toHost[k])`. Checked by `--check-negative`. |
| GOBRA-FW-05, LAN reach | Let a LAN policy open a management port to the host | Assert might fail: `hostSafe(p.Ingress, toHost[k])`. Checked by `--check-negative`. |
| GOBRA-FW-05, host egress | Skip the host-reach check entirely | Postcondition might not hold: `hostSafe(p.Ingress, toHost[k])`. Checked by `--check-negative`. |

### 8.4 G4 `activation`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-ACT-01, command set | Drop `show-zfs-key` from the non-coordinated set | Postcondition might not hold: `!res == (c == CmdStatus || …)`. Checked by `--check-negative`. |
| GOBRA-ACT-01, closed names | `ParseCommand` returns a command for an unknown name | Postcondition might not hold: `ok ==> name == "init" || …`. Checked by `--check-negative`. |
| GOBRA-ACT-02, status floor | `statusOf` maps 0 to `Exit(0)` | Postcondition might not hold: `1 <= res`. Checked by `--check-negative`. |
| GOBRA-ACT-03, lock | `lock` drops `LOCK_EX` | Postcondition might not hold: permission to `unix.Flocked()`. Checked by `--check-negative`. |
| GOBRA-ACT-02, signal status | `report` returns 0 on cancellation | Postcondition might not hold: `1 <= res`. Checked by `--check-negative`. |
| GOBRA-ACT-04, post-setup authority | `afterCommit` no longer returns early without post-setup state | Assert might fail: `runtimeMode(v.mode)`. Checked by `--check-negative`. |
| GOBRA-ACT-05, staged secret table | The Authentik API token is staged as `authentik:authentik` instead of `root:root` | Precondition of call `v.stage(…)` might not hold: `inTable(…)`. Checked by `--check-negative`. |
| GOBRA-ACT-09, boot environment retirement | `afterCommit` removes the boot environment whether or not it was rotated | Assert might fail: `v.post.retireBootEnvironment`. Checked by `--check-negative`. |
| GOBRA-ACT-11, coordinator return | `enterCoordinator` reports a nonzero code when it did not finish | Postcondition might not hold: `!done ==> code == 0`. Checked by `--check-negative`. |
| GOBRA-ACT-11, coordinator exit range | Strengthen the type-derived `exec` range postcondition to `false` | Postcondition might not hold: `false`. Checked by `--check-negative`. |
| GOBRA-ACT-11, forward termination | `coordinatorArgs` never forwards termination for `activate-stdin` | Postcondition might not hold: `name == "activate-stdin" ==> len(res) == 11 && …`. Checked by `--check-negative`. |
| GOBRA-ACT-11, command position | `coordinatorArgs` swaps the executable and the command name | Postcondition might not hold: `res[len(res)-2] == self`. Checked by `--check-negative`. |

### 8.5 G5 `unlock`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-UNL-02, host required | Accept an empty `Host` | Postcondition might not hold: `r.Host != ""`. Checked by `--check-negative`. |
| GOBRA-UNL-02, origin match | Accept any single origin | Postcondition might not hold: `origin == "https://"+r.Host`. Checked by `--check-negative`. |
| GOBRA-UNL-03, group match | Prefix match instead of exact `nas_admin` | Assert might fail: `SplitSpec(header, "\|")[i] == AdminGroup`. Checked by `--check-negative`. |
| GOBRA-UNL-01, one group header | Accept several `Remote-Groups` headers | Postcondition might not hold: `nGroups == 1`. Checked by `--check-negative`. |
| GOBRA-UNL-04, size limit | Allow `MaxBodyBytes+1` | Postcondition might not hold: `r.ContentLength <= MaxBodyBytes`. Checked by `--check-negative`. |
| GOBRA-UNL-04, length required | Accept a zero length | Postcondition might not hold: `0 < r.ContentLength`. Checked by `--check-negative`. |
| GOBRA-UNL-05, control characters | Drop the `HasControl` rejection | Postcondition might not hold: `!HasControlSpec()`. Checked by `--check-negative`. |
| GOBRA-UNL-08, status mapping | `WrongPassword` maps to 403 | Postcondition might not hold: `o == WrongPassword ==> res == http.StatusUnauthorized`. Checked by `--check-negative`. |
| GOBRA-UNL-07, backoff | Sixth failure waits 80 s instead of 160 s | Postcondition might not hold: `res == FailureBackoffBase * pow2(failures-1)`. Checked by `--check-negative`. |
| GOBRA-UNL-07, retry-after | Round down instead of up | Postcondition might not hold: `1 <= res && res <= 300`. Checked by `--check-negative`. |
| GOBRA-UNL-07, throttle | Throttle only waits longer than 1 ns | Postcondition might not hold: `gWait > 0 ==> aerr != nil && …`. Checked by `--check-negative`. |
| GOBRA-UNL-10, connection limit | Count `<=` instead of `<` `MaxConnections` places in `enter` | Fold might fail: `c.n <= MaxConnections` (the mutex invariant). Checked by `--check-negative`. |
| GOBRA-SKP-01, key-holding database | `holdsKey` branch disabled | Assert might fail: `dataset == DatasetUnencrypted` before `MoveDatabase`. Checked by `--check-negative`. |
| GOBRA-SKP-01, move before create | `MoveDatabase` not called | Assert might fail: permission to `unix.NonReplacing()`. Checked by `--check-negative`. |
| GOBRA-SKP-01, created database | Skip the post-create regular-file check | Assert might fail: `created.Mode&unix.S_IFMT == unix.S_IFREG`. Checked by `--check-negative`. |
| GOBRA-SKP-02, owner switch | `asOwner` accepts euid 1 | Postcondition might not hold: `euid == 0`. Checked by `--check-negative`. |
| GOBRA-SET-01, username length | Allow 65 characters | Postcondition might not hold: `len(s) <= 64`. Checked by `--check-negative`. |
| GOBRA-SET-01, leading letter | Accept any first character in `identifier` | Postcondition might not hold: `res == (1 <= len(s) …`. Checked by `--check-negative`. |
| GOBRA-SET-01, reserved pool | Accept the pool name `log` | Postcondition might not hold: `!reservedPool(s)`. Checked by `--check-negative`. |
| GOBRA-SET-02, one disk under two paths | Compare only the device path in `sameDisk` | Postcondition might not hold: `res == (a.Path == b.Path \|\| a.MajorMinor == b.MajorMinor)`. Checked by `--check-negative`. |
| GOBRA-SET-01, component after a slash | Skip the component check after `/` | Loop invariant might not be preserved: `syspath.ComponentSpec(s, j+1)`. Checked by `--check-negative`. |
| GOBRA-SET-02, disk identity | Compare only the device path | Postcondition might not hold: `res == (a == b)`. Checked by `--check-negative`. |
| GOBRA-SET-02, confirmation | Treat any first confirmed path as a match | Postcondition might not hold: `res == confirms(confirmed, path)`. Checked by `--check-negative`. |
| GOBRA-SET-02, earlier mutation | Ignore `started` | Postcondition might not hold: `!started`. Checked by `--check-negative`. |
| GOBRA-SET-02, destructive opt-in | Ignore `destructive` | Postcondition might not hold: `destructive`. Checked by `--check-negative`. |
| GOBRA-SET-03, zero retention | Expire entries when `retain` is zero | Postcondition might not hold: `res == (retain > 0 …`. Checked by `--check-negative`. |
| GOBRA-SET-04, DEL byte | Accept 0x7f in `SecretLine` | Loop invariant might not be preserved: `raw[j] != 0x7f`. Checked by `--check-negative`. |
| GOBRA-SET-05, running mutation | Ignore the `running` status | Postcondition might not hold: `"running" ==> res`. Checked by `--check-negative`. |
| GOBRA-IDN-01, reserved accounts | Leave the automation account out of `Reserved` | Postcondition might not hold: `res == ReservedSpec(s)`. Checked by `--check-negative`. |
| GOBRA-IDN-01, key alphabet | Accept `.` in `ValidKey` | Loop invariant might not be preserved: `keySpec(s[j])`. Checked by `--check-negative`. |
| GOBRA-IDN-01, device groups | Accept any separator in `ValidDevice` | Loop invariant might not be preserved: `deviceSpec(j, s[j])`. Checked by `--check-negative`. |
| GOBRA-IDN-02, folder owner | Skip the username check in `ManagedFolder` | Postcondition might not hold: `len(user) <= 64`. Checked by `--check-negative`. |
| GOBRA-IDN-03, port overflow | Skip the port limit while reading digits | Loop invariant might not be preserved: `value <= maxPort`. Checked by `--check-negative`. |
| GOBRA-IDN-03, port range | Skip the upper limit in `LocalEndpoint` | Postcondition might not hold: `e.Loopback()`. Checked by `--check-negative`. |
| GOBRA-IDN-03, path alphabet | Accept `@` in an endpoint path | Loop invariant might not be preserved: `pathSpec(path[j])`. Checked by `--check-negative`. |
| GOBRA-IDN-03, public host | Accept `/` in a public host | Loop invariant might not be preserved: `hostSpec(s[j])`. Checked by `--check-negative`. |
| GOBRA-IDN-04, backoff | Return 0 after the third attempt | Postcondition might not hold: `minDelay <= res`. Checked by `--check-negative`. |
| GOBRA-IDN-04, uncertain change | Count 408 as a refusal | Postcondition might not hold: `!readOnly && res == Refused ==> …`. Checked by `--check-negative`. |
| GOBRA-IDN-04, repeated change | Ignore `readOnly` in `MayResend` | Postcondition might not hold: `res == (readOnly && …`. Checked by `--check-negative`. |
| GOBRA-IDN-05, disabled marker | Keep the disabled marker on an active account | Postcondition might not hold: `!res.Disabled`. Checked by `--check-negative`. |
| GOBRA-IDN-05, last administrator | Report another administrator when none is left | Postcondition might not hold: `administrators[at] != leaving`. Checked by `--check-negative`. |
| GOBRA-IDN-05, cancellation | Ignore the operation status | Postcondition might not hold: `res == (status == "failed" && …`. Checked by `--check-negative`. |
| GOBRA-IDN-06, foreign object | Ignore ownership in `Foreign` | Postcondition might not hold: `!(res elem seq(owned))`. Checked by `--check-negative`. |
| GOBRA-IDN-06, deletion | Ignore ownership in `MayDelete` | Postcondition might not hold: `res == ((name elem seq(owned)) && …`. Checked by `--check-negative`. |
| GOBRA-IDN-06, extra device | Ignore unexpected devices in `SharedExactly` | Loop invariant might not be preserved: `o[j] == local \|\| …`. Checked by `--check-negative`. |
| GOBRA-IDN-06, foreign device | Ignore `foreign` in `DeviceOwner` | Postcondition might not hold: `ok ==> !foreign && …`. Checked by `--check-negative`. |
| GOBRA-IDN-06, contested device | Give a contested device to the first claimant | Postcondition might not hold: `len(claimants) != 1 ==> owner == holder`. Checked by `--check-negative`. |
| GOBRA-IDN-09, spent reading | Ignore `spent` in `grant` | Postcondition might not hold: `(ap == nil) == old(r.spent)`. Checked by `--check-negative`. |
| GOBRA-IDN-09, reused approval | Ignore `used` in `Take` | Postcondition might not hold: `a != nil && !old(a.used)`. Checked by `--check-negative`. |
| GOBRA-IDN-09, wrong kind | Ignore the kind in `Take` | Postcondition might not hold: `old(a.target.kind) == kind`. Checked by `--check-negative`. |
| GOBRA-IDN-10, reserved account | Skip the `Reserved` check in `ApproveCreateUser` and `ApprovePassword` | Postcondition might not hold: `!identityrule.ReservedSpec(username) && …`. Checked by `--check-negative`. |
| GOBRA-IDN-10, existing account | Skip the existence check in `ApproveCreateUser` | Postcondition might not hold: `!identityrule.ReservedSpec(username) && !present`. Checked by `--check-negative`. |
| GOBRA-IDN-10, last administrator | Skip `AnotherAdministrator` in `ApproveUpdateUser` and `ApproveDeactivate` | Postcondition might not hold: `administrators[at] != username`. Checked by `--check-negative`. |
| GOBRA-IDN-10, unmanaged account | Deactivate an account without the managed mark | Postcondition might not hold: `managed && …`. Checked by `--check-negative`. |
| GOBRA-IDN-10, bootstrap retirement | Skip the replacement checks in `ApproveRetireBootstrap` or the zero-administrator check in `ApproveBootstrapMember` | Postcondition might not hold: `replacement elem seq(administrators)`, `!identityrule.ReservedSpec(replacement)`, `enabledAdministrators == 0`. Checked by `--check-negative`. |
| GOBRA-IDN-10, automation role and token | Grant the role to a non-service or inactive account; accept a token of another user | Postcondition might not hold: `userType == ServiceAccountType && active`, `tokenUser == userRef`. Checked by `--check-negative`. |
| GOBRA-IDN-11, superuser group | Let any group be a superuser group | Postcondition might not hold: `superuser == (name == administrators)`. Checked by `--check-negative`. |
| GOBRA-IDN-11, launcher objects | Accept a provider or application other than the three fixed ones; update a non-embedded outpost | Postcondition might not hold in the `ApproveProvider`, `ApproveApplication` and `ApproveOutpost` contracts. Checked by `--check-negative`. |
| GOBRA-IDN-12, foreign Syncthing object | Replace an existing unowned folder or device | Postcondition might not hold: `!(id elem seq(observed)) \|\| (id elem seq(owned))`. Checked by `--check-negative`. |
| GOBRA-IDN-12, foreign deletion | Skip `MayDelete` when deleting a folder or device | Postcondition might not hold: `(id elem seq(owned)) && (id elem seq(observed))`. Checked by `--check-negative`. |
| GOBRA-IDN-12, restart | Approve a restart that is not needed | Postcondition might not hold: `required`. Checked by `--check-negative`. |
| GOBRA-IDN-07, IPv4 | Accept 127/8; accept 169.254/16 | Postcondition might not hold: `v4Spec(…)`. Checked by `--check-negative`. |
| GOBRA-IDN-07, IPv6 | Accept every first group with `c` or `d` as its second digit, or starting with `f` | Postcondition might not hold: `v6Spec(…)`. Checked by `--check-negative`. |
| GOBRA-IDN-07, names | Accept `localhost`; accept a numeric last label | Postcondition might not hold: `dnsSpec(…)`. Checked by `--check-negative`. |
| GOBRA-IDN-08, separator | Accept `\|` in a group name | Loop invariant might not be preserved: `plainSpec(s[j])`. Checked by `--check-negative`. |
| GOBRA-CKP-02, managed-service mode | Allow any non-`"always"` mode in `actionArgs` (`main.go`) | Postcondition might not hold: `res[1] == "off" \|\| res[1] == "on-demand" \|\| res[1] == "always"` (`main.go:166`). Checked by `--check-negative`. |
| GOBRA-CKP-02, leading flags | Accept `-`-prefixed args without `--` separator (`main.go`) | Loop invariant might not be preserved: `!strings.HasPrefix(args[j], "-") \|\| args[j] == "-"` (`main.go:192`). Checked by `--check-negative`. |
| GOBRA-CKP-02, action arity | Admit extra trailing positional args in `actionArgs` (`main.go`) | Postcondition might not hold: `len(res) == arity(name)` (`main.go:165`). Checked by `--check-negative`. |
| GOBRA-CKP-04, JSON size limit | Admit `maxJSONInput+1` bytes in `readObject` (`payload.go`) | Assert might fail: `len(data) <= maxJSONInput` (`payload.go:98`). Checked by `--check-negative`. |
| GOBRA-CKP-03, hex digest alphabet | Accept `g`–`z` in `isLowerHex` (`payload.go`) | Loop invariant might not be preserved: `'a' <= s[j] && s[j] <= 'f'` (`payload.go:149`). Checked by `--check-negative`. |
| GOBRA-CKP-03 / HARD-02, dump guard | Omit `hardening.DisableDumps()` before `readObject` in `parseFirstStart` (`payload.go`) | Precondition of call `readObject(input , true )` might not hold: `acc(hardening.DumpsDisabled(), _)` (`payload.go:271`). Checked by `--check-negative`. |
| GOBRA-CKP-03, plan digest length | Admit plan digests shorter than 64 chars (`payload.go`) | Assert might fail: `len(p.PlanDigest) == 64` (`payload.go:291`). Checked by `--check-negative`. |
| GOBRA-CKP-03, boolean flag literal | Accept non-boolean string in `boolFlag` (`payload.go`) | Postcondition might not hold: `gRaw == "true" \|\| gRaw == "false"` (`payload.go:327`). Checked by `--check-negative`. |
| GOBRA-CKP, peer authorization | Admit Caddy peer UID when `!p.haveCaddy` in `PeerPolicy.Authorize` (`auth.go`) | Postcondition might not hold: `c.uid == 0 \|\| (p.haveCaddy && c.uid == p.caddyUID)`. Checked by `--check-negative`. |
| GOBRA-CKP-03, job ID length | Accept `NewJobID` shorter than 24 chars (`ids.go`) | Postcondition might not hold: `len(res.String()) == 24`. Checked by `--check-negative`. |
| GOBRA-CKP-03, plan digest length | Accept `NewPlanDigest` shorter than 64 chars (`ids.go`) | Postcondition might not hold: `len(res.String()) == 64`. Checked by `--check-negative`. |
| GOBRA-CKP-02, service mode set | Accept arbitrary mode in `NewServiceMode` (`ids.go`) | Postcondition might not hold: `res.String() == "off" \|\| res.String() == "on-demand" \|\| res.String() == "always"`. Checked by `--check-negative`. |
| GOBRA-CKP-03, device list limit | Accept 257 devices in `NewDevices` (`ids.go`) | Postcondition might not hold: `len(res.list) <= 256`. Checked by `--check-negative`. |
| GOBRA-UNL-06, setup before unlock | `activate` skips the setup-complete refusal | Assert might fail: `setupComplete`. Checked by `--check-negative`. |
| GOBRA-UNL-06, locked before unlock | `activate` skips the already-unlocked answer | Assert might fail: `locked`. Checked by `--check-negative`. |
| GOBRA-UNL-09, outcome range | `Activate` returns an outcome beyond `TimedOut` | Postcondition might not hold: `res.Outcome <= TimedOut`. Checked by `--check-negative`. |
| GOBRA-UNL-11, root start-up | `requireRoot` accepts euid 1 | Postcondition might not hold: `euid == 0`. Checked by `--check-negative`. |
| GOBRA-UNL-11, peer uids | `caddyUIDs` also admits uid 1 | Postcondition might not hold: `k == 0 || k == caddy`. Checked by `--check-negative`. |
| GOBRA-SKP-03, account count | `readAccounts` accepts 1025 accounts | Loop invariant might not be established: `n <= 1024`. Checked by `--check-negative`. |
| GOBRA-SKP-03, exit codes | `exitMismatch` becomes 4 | Postcondition might not hold: `res <= 3`. Checked by `--check-negative`. |
| GOBRA-SKP-03, managed dataset default | The default `--managed-dataset` is `unencrypted` | Assert might fail: `dataset == setupkp.DatasetUnencrypted ==> *datasetFlag == "unencrypted"`. Checked by `--check-negative`. |
| GOBRA-SKP-03, mode | `verify` selects `Create` | Assert might fail: `mode == setupkp.Create ==> *modeFlag == "create"`. Checked by `--check-negative`. |
| GOBRA-SKP-03, exit status | `die` returns 0 | Postcondition might not hold: `res == code`. Checked by `--check-negative`. |
| GOBRA-CKP-01, root before dispatch | `cli` skips the `uid != 0` refusal | Assert might fail: `uid == 0`. Checked by `--check-negative`. |
| GOBRA-HARD-02, dump guard | `parseFirstStart` omits `hardening.DisableDumps()` before reading (same mutation as CKP-03) | Precondition of call `readObject(…)` might not hold: `acc(hardening.DumpsDisabled(), _)`. Checked by `--check-negative`. |

### 8.6 G3 `routerule`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-RT-02, strip first | `At` skips the leading `StripIdentity` | Postcondition might not hold: `res == atSpec(s, k)`. Checked by `--check-negative`. |
| GOBRA-RT-02, single forward-auth | The identity block starts with a second `ForwardAuth` (specification and `At` together) | Postcondition might not hold: `k == s.Require + 2` in `planFacts`. Checked by `--check-negative`. |
| GOBRA-RT-01, closed modes | `ParseAuth` accepts `upstreamx` instead of `upstream` | Postcondition might not hold: `ok == ModeSpec(mode)`. Checked by `--check-negative`. |
| GOBRA-RT-03, spoofable static header | `Admit` skips the registry lookup | Assert might fail: `staticSpec(fixed[i], registry)`. Checked by `--check-negative`. |
| GOBRA-RT-03, leading `?` | `Admit` accepts a static header starting with `?` | Assert might fail: `staticSpec(fixed[i], registry)`. Checked by `--check-negative`. |
| GOBRA-RT-03, case folding | `foldEqual` compares bytes exactly | Postcondition might not hold: `res == foldSpec(a, b)`. Checked by `--check-negative`. |
| GOBRA-RT-03, lower-case map | `lower` adds 31 instead of 32 | Postcondition might not hold: `res == lowerSpec(c)`. Checked by `--check-negative`. |
| GOBRA-RT-03, trusted headers on public routes | `Admit` skips the identity-auth requirement | Postcondition might not hold: `len(claimed) == 0 \|\| s.Auth == Identity`. Checked by `--check-negative`. |
| GOBRA-RT-03, unregistered trusted header | `Admit` skips the registry lookup | Loop invariant might not be preserved: `hasExact(registry, claimed[j])`. Checked by `--check-negative`. |
| GOBRA-RT-04, on-demand upstream | `Admit` ignores `onDemand` | Postcondition might not hold: `!(onDemand && s.Auth == Upstream)`. Checked by `--check-negative`. |
| GOBRA-RT-05, own capability | `OwnCapability` skips the separator check | Postcondition might not hold: `pipeFree(required)`. Checked by `--check-negative`. |
| GOBRA-RT-05, identifier grammar | `ValidID` rejects `-` | Postcondition might not hold: `res == IDSpec(s)`. Checked by `--check-negative`. |
| GOBRA-RT-05, group entries | `GroupsGrant` ignores the administrator group | Loop invariant might not be preserved: `!entryGrants(strings.SplitSpec(groups, "\|")[j], capability, admin)`. Checked by `--check-negative`. |
| GOBRA-RT-05, separator scan | `NoPipe` ignores `\|` | Loop invariant might not be preserved: `s[j] != '\|'`. Checked by `--check-negative`. |
| GOBRA-RT-05, empty administrator group | `AdminGroupOK` accepts the empty name | Postcondition might not hold: `res == (len(admin) > 0 && pipeFree(admin))`. Checked by `--check-negative`. |
| GOBRA-RT-06, registry coverage | `Covers` skips the last required header | Postcondition might not hold: `hasFold(registry, requiredAt(k))`. Checked by `--check-negative`. |

### 8.7 G3 `oplockrule` and `opjournalrule`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-OP-01, closed class set | `Known` rejects `update` | Postcondition might not hold: `res == KnownSpec(name)`. Checked by `--check-negative`. |
| GOBRA-OP-01, sorted listing | `Classes` swaps `first-start` and `identity` | Postcondition might not hold: `res[k] == knownAt(k)`. Checked by `--check-negative`. |
| GOBRA-OP-01, unknown class | `Normalize` stops rejecting unknown classes | Loop invariant might not be preserved: `KnownSpec(classes[j])`. Checked by `--check-negative`. |
| GOBRA-OP-01, wrong name | `sortedNames` writes the first class instead of the marked one | Loop invariant might not be preserved: `entry[RankSpec(slots[j])]`. Checked by `--check-negative`. |
| GOBRA-OP-01, unrequested class | `sortedNames` lists every class | Loop invariant might not be preserved: `entry[RankSpec(slots[j])]`. Checked by `--check-negative`. |
| GOBRA-OP-01, presence | `presence` marks every class as requested | Loop invariant might not be preserved: `present[j] == (knownAt(j) elem entry)`. Checked by `--check-negative`. |
| GOBRA-OP-02, length | `TokenValid` accepts 31 bytes | Postcondition might not hold: `res == TokenSpec(token)`. Checked by `--check-negative`. |
| GOBRA-OP-02, uppercase | `TokenValid` accepts `A-F` | Loop invariant might not be preserved: `hexSpec(token[j])`. Checked by `--check-negative`. |
| GOBRA-OP-03, appliance | `Covers` drops the `appliance` shortcut | Postcondition might not hold: `res == CoverSpec(seq(held), seq(requested))`. Checked by `--check-negative`. |
| GOBRA-OP-03, every class | `Covers` skips the held-class lookup | Loop invariant might not be preserved: `seq(requested)[j] elem seq(held)`. Checked by `--check-negative`. |
| GOBRA-OP-04, token mismatch | `Admit` ignores `recordToken != token` | Postcondition might not hold: `res == AdmitSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-04, lock free | `Admit` ignores `!lockHeld` | Postcondition might not hold: `res == AdmitSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-04, malformed class list | `Admit` ignores `!heldOK` | Postcondition might not hold: `res == AdmitSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-05, inherited token | `Decide` acquires the lock although a token is present | Postcondition might not hold: `res == PlanSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-05, empty command | `Decide` launches without a command | Postcondition might not hold: `res == PlanSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-06, repeated key | `ReplaceEnv` keeps every inherited key entry | Loop invariant might not be preserved: `!prefixed(out[j], prefix)`. Checked by `--check-negative`. |
| GOBRA-OP-06, dropped entries | `ReplaceEnv` drops every inherited entry | Loop invariant might not be preserved: `environment[j] elem seq(out)[:n]`. Checked by `--check-negative`. |
| GOBRA-OP-07, default path | `SearchPath` falls back to the empty path | Postcondition might not hold: `res == PathSpec(seq(environment))`. Checked by `--check-negative`. |
| GOBRA-OP-07, slash | `HasSlash` ignores `/` | Loop invariant might not be preserved: `name[j] != '/'`. Checked by `--check-negative`. |
| GOBRA-OP-07, empty element | `Candidates` reads an empty `PATH` element as the root of the name | Loop invariant might not be preserved: `out[j] == DirSpec(dirs[j]) + "/" + name`. Checked by `--check-negative`. |
| GOBRA-OP-07, direct names | `Candidates` searches `PATH` for a name containing `/` | Postcondition might not hold: `direct == SlashSpec(name)`. Checked by `--check-negative`. |
| GOBRA-OP-08, fingerprint | `Decide` resumes a journal of another fingerprint | Postcondition might not hold: `res == OpenSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-08, manual recovery | `Decide` resumes a journal awaiting manual recovery | Postcondition might not hold: `res == OpenSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-08, finished schema | `Decide` replaces a finished journal of an unknown schema | Postcondition might not hold: `res == OpenSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-09, acknowledgement | `DecideAcknowledge` acknowledges a journal that is not awaiting recovery | Postcondition might not hold: `res == AcknowledgeSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-09, recovery fingerprint | `DecideRecover` completes a step of another fingerprint | Postcondition might not hold: `res == RecoverSpec(`. Checked by `--check-negative`. |
| GOBRA-OP-09, recovery step | `DecideRecover` completes a step that is not awaiting recovery | Postcondition might not hold: `res == RecoverSpec(`. Checked by `--check-negative`. |

### 8.8 G3 `restorerule`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-STATE-09, symlink and other types | `Member` also admits type flag `2` (symlink) | Postcondition might not hold: res == MemberSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-09, sparse | `Member` ignores a sparse record | Postcondition might not hold: res == MemberSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-09, duplicate | `Member` ignores a repeated name | Postcondition might not hold: res == MemberSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-09, member count | `Member` ignores the member limit | Postcondition might not hold: res == MemberSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-09, unsafe name | `Member` ignores an invalid name | Postcondition might not hold: res == MemberSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-09, size limit | `Member` ignores the refused size total | Postcondition might not hold: res == MemberSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-09, directory name | `MemberKey` keeps the trailing slash | Postcondition might not hold: res == name[:len(name)-1]. Checked by `--check-negative`. |
| GOBRA-STATE-10, unique registry | `Unique` never reports a repeat | Loop invariant might not be preserved: `!(entry[j] elem entry[:j])`. Checked by `--check-negative`. |
| GOBRA-STATE-10, wrong authority | `Resolve` returns position 0 for a match | Postcondition might not hold: names[idx] == name. Checked by `--check-negative`. |
| GOBRA-STATE-10, unknown authority | `Resolve` maps an unknown name to position 0 | Postcondition might not hold: names[idx] == name. Checked by `--check-negative`. |
| GOBRA-STATE-11, payload length | `SameSet` skips the length comparison | Postcondition might not hold: res == SameSetSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-11, undeclared payload | `SameSet` skips the present-in-manifest check | Loop invariant might not be preserved: `actualAtEntry[j] elem expectedAtEntry`. Checked by `--check-negative`. |
| GOBRA-STATE-11, missing payload | `SameSet` skips the manifest-in-present check | Loop invariant might not be preserved: `expectedAtEntry[j] elem actualAtEntry`. Checked by `--check-negative`. |
| GOBRA-STATE-11, top level | `TopLevel` accepts any pair ending in `manifest.json` | Postcondition might not hold: res == TopLevelSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-12, digest | `FirstFailure` skips the digest comparison | Loop invariant might not be preserved: `VerifiedSpec(...)`. Checked by `--check-negative`. |
| GOBRA-STATE-12, existence | `FirstFailure` skips the existence check | Loop invariant might not be preserved: `VerifiedSpec(...)`. Checked by `--check-negative`. |
| GOBRA-STATE-13, format | `SupportedFormat` accepts an older schema | Postcondition might not hold: res == (schema == wantSchema. Checked by `--check-negative`. |
| GOBRA-STATE-13, producer | `CompatibleVersion` skips the prefix comparison | Postcondition might not hold: res == CompatibleSpec(. Checked by `--check-negative`. |
| GOBRA-STATE-13, version prefix | `prefix` accepts a leading dot | Postcondition might not hold: res == PrefixSpec(s). Checked by `--check-negative`. |
| GOBRA-STATE-13, digit run | `digits` accepts letters | Loop invariant might not be preserved: `digitEnd(s, i) == digitEnd(s, j)`. Checked by `--check-negative`. |
| GOBRA-STATE-13, pinned rollback | `Prune` removes a pinned bundle | Postcondition might not hold: res == PruneSpec(. Checked by `--check-negative`. |

### 8.9 G3 `v2policy`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-V2P-12, unit syntax | `Unit` skips the unit-name check | Postcondition might not hold: `res == (syspath.UnitSpec(unit) && unitSuffixSpec(unit) && !ReservedUnitSpec(unit) ...`. Checked by `--check-negative`. |
| GOBRA-V2P-12, reserved units | `Unit` admits a reserved appliance unit | Postcondition might not hold: `res == (syspath.UnitSpec(unit) ...`. Checked by `--check-negative`. |
| GOBRA-V2P-12, reserved list | `ReservedUnit` omits `sshd` | Postcondition might not hold: `res == ReservedUnitSpec(unit)`. Checked by `--check-negative`. |
| GOBRA-V2P-12, generated units | `Owned` refuses a generated `nas-v2-` unit | Postcondition might not hold: `res == (syspath.UnitSpec(unit) && ... generatedSpec(unit) ...)`. Checked by `--check-negative`. |
| GOBRA-V2P-03, executable | `Executable` accepts an unclean path | Postcondition might not hold: `res == (syspath.CleanSpec(executable) && executable != "/")`. Checked by `--check-negative`. |
| GOBRA-V2P-03, workload kind | `Workload` admits an unknown kind | Postcondition might not hold: `res == WorkloadSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-04, inverted range | `Listener` ignores an inverted range | Postcondition might not hold: `res == ListenerSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-04, single port | `Listener` accepts a single port with different bounds | Postcondition might not hold: `res == ListenerSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-04, port bounds | `Listener` admits ports outside 1..65535 | Postcondition might not hold: `res == ListenerSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-04, protocol | `Listener` admits protocols other than TCP or UDP | Postcondition might not hold: `res == ListenerSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-10, PCI length | `pciSelector` admits a longer selector | Postcondition might not hold: `res == pciAt(s)`. Checked by `--check-negative`. |
| GOBRA-V2P-10, PCI hex digit | `isHexByte` rejects uppercase digits | Postcondition might not hold: `res == hexByteSpec(c)`. Checked by `--check-negative`. |
| GOBRA-V2P-10, PCI grammar | `Accelerator` drops the mode requirement of a VM | Postcondition might not hold: `res == AcceleratorSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-11, unknown condition | `Dependency` admits an unknown condition | Postcondition might not hold: `res == DependencySpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-06/07, clean root | `Outpost` stops establishing that its prefix is clean | Precondition of call might not hold: `syspath.CleanSpec(root)`. Checked by `--check-negative`. |
| GOBRA-PATH-04, unit suffix | `NewUnit` ignores the suffix | Postcondition might not hold: `(err == nil) == (UnitSpec(s) && ...)`. Checked by `--check-negative`. |
| GOBRA-PATH-04, suffix list | `hasUnitSuffix` forgets `.mount` | Postcondition might not hold: `res == (strings.HasSuffix(s, ".service") ...)`. Checked by `--check-negative`. |
| GOBRA-V2-14, recovery hook | `ClaimRollback` claims without a record for any caller | Postcondition might not hold: `claimed == (recordExists ? ... : fromRecoveryHook)`. Checked by `--check-negative`. |
| GOBRA-V2-06, exhausted budget | `ReserveNode` accepts a negative budget | Postcondition might not hold: `(decision == NodesExceeded) == (depth <= MaxYAMLDepth && remaining <= 0)`. Checked by `--check-negative`. |
| GOBRA-V2P-01, control bytes | `Path` ignores control bytes | Loop invariant might not be preserved: `!syspath.ControlSpec(value[j])`. Checked by `--check-negative`. |
| GOBRA-V2P-01, absolute | `Path` accepts a relative path as clean input | Postcondition might not hold: `res == PathSpec(value)`. Checked by `--check-negative`. |
| GOBRA-V2P-01, component compare | `Beneath` skips the byte comparison | Loop invariant might not be preserved: `path[j] == root[j]`. Checked by `--check-negative`. |
| GOBRA-V2P-01, component boundary | `Beneath` accepts `/a/bc` below `/a/b` | Postcondition might not hold: `res == BeneathSpec(root, path)`. Checked by `--check-negative`. |
| GOBRA-V2P-01, containment | `Contained` skips the below-root test | Postcondition might not hold: `res == ContainedSpec(root, value)`. Checked by `--check-negative`. |
| GOBRA-V2P-01, no traversal | `Contained` drops the clean-path lemma | Postcondition might not hold: `!HasDotSegmentSpec(value)`. Checked by `--check-negative`. |
| GOBRA-V2P-09, declared reference | `Contains` never finds a name | Loop invariant might not be preserved: `items[j] != s`. Checked by `--check-negative`. |
| GOBRA-V2P-09, implicit access | `Declared` drops the implicit `access` capability | Postcondition might not hold: `res == (capability == AccessCapability ...`. Checked by `--check-negative`. |
| GOBRA-V2P-06, wildcard | `unsafeByte` accepts `#` | Postcondition might not hold: `res == unsafeAt(s, i)`. Checked by `--check-negative`. |
| GOBRA-V2P-06, Unicode space | `unsafeByte` accepts `E3 80` as a space | Postcondition might not hold: `res == unsafeAt(s, i)`. Checked by `--check-negative`. |
| GOBRA-V2P-06, placeholder brace | `unsafeByte` accepts `{` | Postcondition might not hold: `res == unsafeAt(s, i)`. Checked by `--check-negative`. |
| GOBRA-V2P-06, scan | `Unsafe` ignores every byte | Loop invariant might not be preserved: `!unsafeAt(s, j)`. Checked by `--check-negative`. |
| GOBRA-V2P-06, dot segment | `DotSegment` misses `.` before a slash | Loop invariant might not be preserved: `!DotSegmentAt(s, j)`. Checked by `--check-negative`. |
| GOBRA-V2P-06, encoding | `Route` skips the decoding failure | Postcondition might not hold: `res == RouteSpec(raw, decoded, decodeOK)`. Checked by `--check-negative`. |
| GOBRA-V2P-06, decoded form | `Route` skips the decoded-form check | Postcondition might not hold: `res == RouteSpec(raw, decoded, decodeOK)`. Checked by `--check-negative`. |
| GOBRA-V2P-07, outpost | `Outpost` swaps its arguments | Precondition of call might not hold: `syspath.CleanSpec(root)` (the canonical route is not a clean root). Checked by `--check-negative`. |
| GOBRA-V2P-07, Cockpit prefix | `Reserved` ignores the owner flag | Postcondition might not hold: `res == (!owner && ...)`. Checked by `--check-negative`. |
| GOBRA-V2P-08, root overlap | `Register` ignores a registered root route | Assert might fail: `RegisterSpec(registered, canonical) == RegisterOK`. Checked by `--check-negative`. |
| GOBRA-V2P-09, undeclared capability | `RouteAuth` skips the declared check | Postcondition might not hold: `res == AuthSpec(mode, named, capability, listed)`. Checked by `--check-negative`. |
| GOBRA-V2P-09, capability on a public route | `RouteAuth` skips the named-capability check | Postcondition might not hold: `res == AuthSpec(mode, named, capability, listed)`. Checked by `--check-negative`. |

### 8.10 G3 `v2service`

| ID | Mutation | Reported error |
|---|---|---|
| GOBRA-V2P-02, template variable | `hasUser` accepts `{user` without the closing brace | Assert might fail: `userAt(s, i)`. Checked by `--check-negative`. |
| GOBRA-V2P-02, cache backup | `Resource` lets ephemeral state be backed up | Postcondition might not hold: `res == ResourceSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-02, snapshot dataset | `Resource` skips the dataset requirement | Postcondition might not hold: `res == ResourceSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-02, mount conflict | `Attach` admits a repeated mount target | Postcondition might not hold: `res == AttachSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-02, VM tag | `Attach` skips the virtiofs tag | Postcondition might not hold: `res == AttachSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-02, file credential | `CredentialFile` accepts a file credential without a path | Postcondition might not hold: `res == (use != "file" \|\| hasMount)`. Checked by `--check-negative`. |
| GOBRA-V2P-03, unit type | `Unit` skips the suffix check | Postcondition might not hold: `res ==> syspath.UnitSpec(unit) && unitSuffixSpec(unit)`. Checked by `--check-negative`. |
| GOBRA-V2P-04, reserved range | `Listener` checks only the first port of a range | Postcondition might not hold: `res == ListenerSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-04, remapped range | `Listener` admits a remapped range | Postcondition might not hold: `res == ListenerSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-05, VLAN runtime | `Network` admits a VLAN on a native runtime | Postcondition might not hold: `res == NetworkSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-05, isolated runtime | `Network` admits isolated networking on a native runtime | Postcondition might not hold: `res == NetworkSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-05, session endpoints | `Network` admits a route or listener on an isolated session | Postcondition might not hold: `res == NetworkSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-05, bridged runtime | `ManagedBridge` leaves out Compose | Postcondition might not hold: `res == ManagedBridgeSpec(managed, runtime)`. Checked by `--check-negative`. |
| GOBRA-V2P-10, VM passthrough | `Accelerator` admits a shared GPU on a VM | Postcondition might not hold: `res == AcceleratorSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-10, passthrough outside a VM | `Accelerator` admits passthrough on a container | Postcondition might not hold: `res == AcceleratorSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-10, unknown GPU mode | `Accelerator` admits unknown modes outside a VM | Postcondition might not hold: `res == AcceleratorSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-03, session lifecycle | `Workload` admits a session with a schedule list | Postcondition might not hold: `res == WorkloadSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-03, session runtime | `Workload` admits a session on a non-OCI runtime | Postcondition might not hold: `res == WorkloadSpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-11, self | `Dependency` admits a self edge | Postcondition might not hold: `res == DependencySpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-11, duplicate | `Dependency` admits a repeated target | Postcondition might not hold: `res == DependencySpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-11, disabled | `Dependency` admits an enabled service on a disabled one | Postcondition might not hold: `res == DependencySpec(...)`. Checked by `--check-negative`. |
| GOBRA-V2P-11, unknown | `Dependency` admits an undeclared target | Postcondition might not hold: `res == DependencySpec(...)`. Checked by `--check-negative`. |

### 8.11 Requirements without a negative control

A row here has no `check_mutation` because no postcondition, assertion or precondition of a verified body states it, so a mutation could not make the verifier fail on it. The reason and the covering evidence are given instead. Do not read these requirements as proven by §8.

| ID | No negative control: reason | Covering evidence |
|---|---|---|
| GOBRA-LINE-04 | `restoreTermios` is an unconditional deferred call with no contract that states the restore | `TestPromptRestoresTerminalSettings` |
| GOBRA-EXEC-02 | stdin is `nil` by construction in `RunRoot`; the claim is the absence of an assignment, not a postcondition | `TestInstallSecretPipesExactBytesUsingNoninteractiveSudo` |
| GOBRA-KP-05 | `Get`, `Has`, `Remove` and `Store` state only permissions (`resSecret.Mem()`); fail-closed behaviour is control flow | `tests/test_nas_secrets_blackbox.py`, `nassecrets` tests |
| GOBRA-STATE-01 | type-checker property of `nasstate` (C-15), not a Gobra job | `TestTypestateRejectsMisuseAtCompileTime` |
| GOBRA-STATE-02 | retired row | none |
| GOBRA-STATE-06 | `replaceAuthority`, `removeAuthority`, `copyRegular` and `openRegular` carry crash-freedom and permission contracts only; `os.Root` confinement is A-6 | `TestReplaceAndRemoveRefuseSymlinkAuthority`, `TestRootFileOperationsUseTheNamedEntry` |
| GOBRA-FW-04 | the guarded code (`v2spec.registerListener`, `nas-v2` `networkListener.port`) is outside Gobra; the verdict itself is V2P-04 | `TestListenersCannotClaimTheManagementPlane` |
| GOBRA-V2-02 | effect ordering of `run`, `rollback`, `restore` is not proven (C-19) | `TestRollbackAndRetry`, `TestRollbackFailureRetainsCopyAndRestoresOtherFiles` |
| GOBRA-CKP-05 | `runWorker` and `execute` are trusted wrappers (§3.1); proof pending | `TestExecute` |
| GOBRA-IDN-13 | not Gobra: `identity` is untranslatable (C-20) | `TestOnlyApprovedWritesReachTheHTTPClients` |
| GOBRA-ACT-06 | file modes are literals (`0o400`, `Chmod(0o400)`); no postcondition states them | `tests/test_nas_secrets_blackbox.py` |
| GOBRA-ACT-07 | `privateRuntimeBase` and `transactionDir` checks use `os.Lstat` results the stubs leave opaque | `tests/test_nas_secrets_blackbox.py` |
| GOBRA-ACT-08 | `v2StartUnits` decodes through the opaque `json.Unmarshal` (C-09) | `tests/test_nas_secrets_blackbox.py` |
| GOBRA-ACT-10 | the password path is a chain of preconditions on callees (`NewKeePassPassword`, `Unlock`); no postcondition of its own | `tests/test_nas_secrets_blackbox.py` |
| GOBRA-STO-03 | `linkedNode` states only a clean non-root result, which holds for any mutation of the `/dev` confinement; the walk is a runtime check | `TestLinkedNodeStaysInDev`, `TestDeviceCheckRefusesOtherFiles` |

A negative run requires each `check_mutation` to be rejected with exactly one error (`Gobra found 1 error.`) at the targeted file and matching the expected assertion, and the `finish_negative` guard requires a control for every verified file with a postcondition. The `unit_seconds` table in `scripts/gobra-check.sh` holds measured CI seconds per unit and only orders the shards; it is not a bound.
