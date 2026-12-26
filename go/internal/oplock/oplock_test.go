package oplock

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/audit"
)

var tokenPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func setup(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "operations")
	previous := OperationRoot
	OperationRoot = root
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	t.Setenv(CoordinationTokenEnv, "")
	_ = os.Unsetenv(CoordinationTokenEnv)
	t.Cleanup(func() { OperationRoot = previous })
	return root
}

func lockContents(t *testing.T, root string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, LockPathName))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func acquire(t *testing.T, action string, classes ...string) *Operation {
	t.Helper()
	operation, err := Acquire(action, classes, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(operation.Release)
	return operation
}

func busyErr(err error) *OperationBusyError {
	var target *OperationBusyError
	if errors.As(err, &target) {
		return target
	}
	return nil
}

func mustState(t *testing.T) map[string]any {
	t.Helper()
	state, err := OperationState()
	if err != nil {
		t.Fatal(err)
	}
	return state.AsJSON()
}

func TestAcquireUsesOneKernelLockAndPublishesMetadata(t *testing.T) {
	root := setup(t)
	operation, err := Acquire("backup", []string{"storage"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(operation.Active.Classes, []string{"storage"}) || !tokenPattern.MatchString(operation.Active.CoordinationToken) {
		t.Fatalf("active = %+v", operation.Active)
	}
	var metadata map[string]any
	if err := json.Unmarshal([]byte(lockContents(t, root)), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["tokenDigest"] != tokenDigest(operation.Active.CoordinationToken) || metadata["action"] != "backup" ||
		!reflect.DeepEqual(metadata["classes"], []any{"storage"}) || metadata["pid"] != float64(os.Getpid()) {
		t.Fatalf("metadata = %v", metadata)
	}
	if strings.Contains(lockContents(t, root), operation.Active.CoordinationToken) {
		t.Fatal("the group can read the coordination token")
	}
	state := mustState(t)
	if !reflect.DeepEqual(state["busyClasses"], []string{"storage"}) || state["snapshotSemantics"] != "advisory-single-kernel-flock" {
		t.Fatalf("state = %v", state)
	}
	if os.Getenv(CoordinationTokenEnv) != operation.Active.CoordinationToken {
		t.Fatal("token env was not published")
	}
	operation.Release()
	if lockContents(t, root) != "" {
		t.Fatal("lock metadata was not cleared")
	}
	if _, set := os.LookupEnv(CoordinationTokenEnv); set {
		t.Fatal("token env was not restored")
	}
	if got := mustState(t)["busyClasses"]; len(got.([]string)) != 0 {
		t.Fatalf("busy = %v", got)
	}
}

func TestDisjointMutationClassesStillSerialize(t *testing.T) {
	setup(t)
	acquire(t, "backup", "storage")
	_ = os.Unsetenv(CoordinationTokenEnv)
	_, err := Acquire("identity", []string{"identity"}, Options{})
	if busyErr(err) == nil || !strings.Contains(err.Error(), "Another privileged operation conflicts with identity") {
		t.Fatalf("err = %v", err)
	}
}

func TestNestedChildValidationUsesLiveTokenAndClassCoverage(t *testing.T) {
	setup(t)
	outer := acquire(t, "outer", "identity", "runtime")
	token := outer.Active.CoordinationToken
	if err := ValidateCoordinationToken(token, []string{"identity"}); err != nil {
		t.Fatal(err)
	}
	nested, err := Acquire("nested", []string{"runtime"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if nested.Active.CoordinationToken != token {
		t.Fatal("nested operation did not inherit the token")
	}
	nested.Release()
	if os.Getenv(CoordinationTokenEnv) != token {
		t.Fatal("nested release altered the outer token")
	}
	err = ValidateCoordinationToken(token, []string{"storage"})
	if busyErr(err) == nil || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("err = %v", err)
	}
	outer.Release()
	if busyErr(ValidateCoordinationToken(token, []string{"identity"})) == nil {
		t.Fatal("stale token accepted")
	}
}

func TestApplianceClassCoversNestedClassesWithoutExpandingLockFiles(t *testing.T) {
	root := setup(t)
	operation := acquire(t, "first-start", "appliance")
	if !reflect.DeepEqual(operation.Active.Classes, []string{"appliance"}) {
		t.Fatal(operation.Active.Classes)
	}
	if got := mustState(t)["busyClasses"]; !reflect.DeepEqual(got, []string{"appliance"}) {
		t.Fatal(got)
	}
	if err := ValidateCoordinationToken(operation.Active.CoordinationToken, []string{"storage", "identity"}); err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(root, "*.lock"))
	if !reflect.DeepEqual(matches, []string{filepath.Join(root, backupLockName), filepath.Join(root, LockPathName)}) {
		t.Fatal(matches)
	}
}

func TestReadMetadataTreatsUnreadableContentAsAbsent(t *testing.T) {
	root := setup(t)
	if err := EnsureRoot(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, LockPathName)
	cases := map[string][]byte{
		"deeply nested": []byte(strings.Repeat("[", 200000) + "0" + strings.Repeat("]", 200000)),
		"invalid utf-8": {0xff, 0xfe, '{', '}'},
		"not an object": []byte("[1,2]"),
		"empty":         []byte("  \n"),
		"truncated":     []byte("{not json"),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, content, 0o660); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if got := readMetadata(file); got != nil {
				t.Fatalf("metadata = %v", got)
			}
		})
	}
}

func TestCheckFreeHoldsNothing(t *testing.T) {
	setup(t)
	if err := CheckFree("first-start"); err != nil {
		t.Fatal(err)
	}
	operation := acquire(t, "backup", "storage")
	if err := CheckFree("first-start"); busyErr(err) == nil {
		t.Fatalf("err = %v", err)
	}
	operation.Release()
	if err := CheckFree("first-start"); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseAfterFailureFreesGlobalLock(t *testing.T) {
	setup(t)
	err := WithOperation("update", []string{"update", "runtime"}, Options{}, func(ActiveOperation) error {
		return errors.New("boom")
	})
	if err == nil || err.Error() != "boom" {
		t.Fatalf("err = %v", err)
	}
	if got := mustState(t)["busyClasses"].([]string); len(got) != 0 {
		t.Fatal(got)
	}
	if err := WithOperation("after", []string{"storage"}, Options{}, func(ActiveOperation) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownClassAndBadTokenFailClosed(t *testing.T) {
	setup(t)
	_, err := Acquire("bad", []string{"not-a-class"}, Options{})
	var value *ValueError
	if !errors.As(err, &value) || err.Error() != "Unknown appliance operation class: not-a-class" {
		t.Fatalf("err = %v", err)
	}
	if _, err := Acquire("bad", nil, Options{}); !errors.As(err, &value) || err.Error() != "At least one operation class is required" {
		t.Fatalf("err = %v", err)
	}
	for _, token := range []string{"../../bad", "", strings.Repeat("A", 32), strings.Repeat("a", 33)} {
		err := ValidateCoordinationToken(token, []string{"storage"})
		if busyErr(err) == nil || !strings.Contains(err.Error(), "malformed") {
			t.Fatalf("token %q: err = %v", token, err)
		}
	}
}

func TestDifferentLiveOwnerTokenIsRejected(t *testing.T) {
	setup(t)
	acquire(t, "parent", "state")
	err := ValidateCoordinationToken(strings.Repeat("0", 32), []string{"state"})
	if busyErr(err) == nil || !strings.Contains(err.Error(), "different operation") {
		t.Fatalf("err = %v", err)
	}
}

func TestOwnerHandoffBeforeProbeRejectsOldMetadata(t *testing.T) {
	root := setup(t)
	parent := acquire(t, "parent", "state")
	original := lockFile
	defer func() { lockFile = original }()
	lockFile = func(file *os.File, flags int) error {
		replacement := Metadata(strings.Repeat("b", 32), "new-owner", []string{"state"}, os.Getpid())
		if err := os.WriteFile(filepath.Join(root, LockPathName), []byte(replacement), 0o660); err != nil {
			t.Fatal(err)
		}
		return original(file, flags)
	}
	err := ValidateCoordinationToken(parent.Active.CoordinationToken, []string{"state"})
	if busyErr(err) == nil || !strings.Contains(err.Error(), "different operation") {
		t.Fatalf("err = %v", err)
	}
}

func TestProbesDoNotConflictAndAcquireRetriesAProbe(t *testing.T) {
	setup(t)
	probe, err := openLock()
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if err := flock(probe, probeFlags); err != nil {
		t.Fatal(err)
	}
	if state, err := OperationState(); err != nil || len(state.Active) != 0 {
		t.Fatalf("a probe was reported as an operation: %+v, %v", state, err)
	}
	original := lockFile
	defer func() { lockFile = original }()
	attempts := 0
	lockFile = func(file *os.File, flags int) error {
		attempts++
		err := original(file, flags)
		unlock(probe)
		return err
	}
	acquire(t, "job", "state")
	if attempts != 2 {
		t.Fatalf("attempts = %d", attempts)
	}
}

func TestMalformedHeldClassesDoNotCover(t *testing.T) {
	root := setup(t)
	parent := acquire(t, "parent", "state")
	for _, classes := range []string{`"state"`, `["state",1]`, `null`} {
		body := `{"tokenDigest":"` + tokenDigest(parent.Active.CoordinationToken) + `","action":"parent","classes":` + classes + "}\n"
		if err := os.WriteFile(filepath.Join(root, LockPathName), []byte(body), 0o660); err != nil {
			t.Fatal(err)
		}
		err := ValidateCoordinationToken(parent.Active.CoordinationToken, []string{"state"})
		if busyErr(err) == nil || !strings.Contains(err.Error(), "does not cover") {
			t.Fatalf("classes %s: err = %v", classes, err)
		}
	}
}

func TestOperationStateIgnoresStaleUnlockedMetadata(t *testing.T) {
	root := setup(t)
	if err := EnsureRoot(); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(root, LockPathName)
	body := `{"token":"` + strings.Repeat("a", 32) + `","action":"old","classes":["storage"]}` + "\n"
	if err := os.WriteFile(stale, []byte(body), 0o660); err != nil {
		t.Fatal(err)
	}
	state := mustState(t)
	if len(state["busyClasses"].([]string)) != 0 || len(state["active"].([]any)) != 0 {
		t.Fatalf("state = %v", state)
	}
}

func TestHeldLockWithUnreadableMetadataReportsUnknownOperation(t *testing.T) {
	root := setup(t)
	for name, body := range map[string]string{
		"unparseable":       "{not json",
		"malformed classes": `{"token":"` + strings.Repeat("a", 32) + `","action":"backup","classes":"storage"}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			operation := acquire(t, "backup", "storage")
			if err := os.WriteFile(filepath.Join(root, LockPathName), []byte(body), 0o660); err != nil {
				t.Fatal(err)
			}
			state, err := OperationState()
			if err != nil {
				t.Fatal(err)
			}
			if len(state.BusyClasses) != 0 || len(state.Active) != 1 {
				t.Fatalf("state = %+v", state)
			}
			active := state.Active[0]
			if active.Action != "unknown" || len(active.Classes) != 0 || active.PID != nil ||
				!strings.Contains(active.Diagnostic, "metadata is missing or unreadable") {
				t.Fatalf("active = %+v", active)
			}
			operation.Release()
		})
	}
}

func TestOperationStateReportsLiveMetadataVerbatim(t *testing.T) {
	root := setup(t)
	operation := acquire(t, "backup", "storage")
	body := `{"token":"` + operation.Active.CoordinationToken + `","classes":["storage","runtime",3],"pid":"x"}` + "\n"
	if err := os.WriteFile(filepath.Join(root, LockPathName), []byte(body), 0o660); err != nil {
		t.Fatal(err)
	}
	state, err := OperationState()
	if err != nil {
		t.Fatal(err)
	}
	want := []ActiveInfo{{Action: "operation", Classes: []string{"runtime", "storage"}, PID: "x"}}
	if !reflect.DeepEqual(state.Active, want) || !reflect.DeepEqual(state.BusyClasses, []string{"runtime", "storage"}) {
		t.Fatalf("state = %+v", state)
	}
}

func TestCurrentCoordinationTokenReadsEnvironmentForNestedProcess(t *testing.T) {
	setup(t)
	if _, err := CurrentCoordinationToken(); err == nil {
		t.Fatal("expected error without token")
	}
	t.Setenv(CoordinationTokenEnv, strings.Repeat("b", 32))
	got, err := CurrentCoordinationToken()
	if err != nil || got != strings.Repeat("b", 32) {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestInProcessTokenWinsOverEnvironment(t *testing.T) {
	setup(t)
	operation := acquire(t, "a", "state")
	t.Setenv(CoordinationTokenEnv, strings.Repeat("c", 32))
	got, _ := CurrentCoordinationToken()
	if got != operation.Active.CoordinationToken {
		t.Fatalf("got %q", got)
	}
}

func TestEnsureRootRejectsUntrustedRoots(t *testing.T) {
	root := setup(t)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, root); err != nil {
		t.Fatal(err)
	}
	if err := EnsureRoot(); err == nil || !strings.Contains(err.Error(), "not a trusted directory") {
		t.Fatalf("symlink root: %v", err)
	}
	_ = os.Remove(root)
	if err := os.WriteFile(root, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := EnsureRoot(); err == nil || !strings.Contains(err.Error(), "not a trusted directory") {
		t.Fatalf("file root: %v", err)
	}
	_ = os.Remove(root)
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureRoot(); err == nil || !strings.Contains(err.Error(), "grants access to other users") {
		t.Fatalf("world-accessible root: %v", err)
	}
}

func TestEnsureRootMissingRequiresUnprivilegedOptIn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("privileged branch creates the directory")
	}
	root := setup(t)
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "")
	err := EnsureRoot()
	if err == nil || !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "NAS operation root is missing: "+root) {
		t.Fatalf("err = %v", err)
	}
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	if err := EnsureRoot(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(root)
	if err != nil || info.Mode()&os.ModeSetgid == 0 || info.Mode().Perm() != 0o770 {
		t.Fatalf("mode = %v err %v", info.Mode(), err)
	}
}

func TestLockFileRejectsSymlinkAndWorldAccess(t *testing.T) {
	root := setup(t)
	if err := EnsureRoot(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, LockPathName)
	if err := os.Symlink("/dev/null", path); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire("x", []string{"state"}, Options{}); err == nil {
		t.Fatal("symlinked lock accepted")
	}
	_ = os.Remove(path)
	if err := os.WriteFile(path, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire("x", []string{"state"}, Options{}); err == nil || !strings.Contains(err.Error(), "grants access to other users") {
		t.Fatalf("err = %v", err)
	}
}

func TestLockFileModeIsNormalized(t *testing.T) {
	root := setup(t)
	acquire(t, "a", "state")
	info, err := os.Stat(filepath.Join(root, LockPathName))
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("mode = %v err %v", info.Mode(), err)
	}
}

func TestBlockingAcquireWaitsForHolder(t *testing.T) {
	setup(t)
	first := acquire(t, "first", "state")
	_ = os.Unsetenv(CoordinationTokenEnv)
	done := make(chan error, 1)
	go func() {
		operation, err := Acquire("second", []string{"state"}, Options{Blocking: true})
		if err == nil {
			operation.Release()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("blocking acquire returned early: %v", err)
	default:
	}
	first.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

const helperEnv = "NAS_OPLOCK_TEST_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "hold" {
		operation, err := Acquire("backup", []string{"storage"}, Options{})
		if err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(3)
		}
		os.Stdout.WriteString(operation.Active.CoordinationToken + "\n")
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestProcessCrashReleasesLockAndInvalidatesNestedToken(t *testing.T) {
	root := setup(t)
	if err := EnsureRoot(); err != nil {
		t.Fatal(err)
	}
	holder := exec.Command(os.Args[0], "-test.run=^$")
	holder.Env = append(os.Environ(), helperEnv+"=hold", "NAS_OPERATION_ROOT="+root, "NAS_STATE_ALLOW_UNPRIVILEGED=1")
	stdin, _ := holder.StdinPipe()
	stdout, _ := holder.StdoutPipe()
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Process.Kill(); _ = holder.Wait(); _ = stdin.Close() }()
	token, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	token = strings.TrimSpace(token)
	if !tokenPattern.MatchString(token) {
		t.Fatalf("token %q", token)
	}
	if _, err := Acquire("identity", []string{"identity"}, Options{}); busyErr(err) == nil {
		t.Fatalf("disjoint mutation bypassed the process-owned lock: %v", err)
	}
	if err := ValidateCoordinationToken(token, []string{"storage"}); err != nil {
		t.Fatal(err)
	}
	if err := holder.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = holder.Wait()
	if got := mustState(t)["busyClasses"].([]string); len(got) != 0 {
		t.Fatal(got)
	}
	if busyErr(ValidateCoordinationToken(token, []string{"storage"})) == nil {
		t.Fatal("stale token accepted after crash")
	}
	after := acquire(t, "after-crash", "identity")
	if got := mustState(t)["busyClasses"]; !reflect.DeepEqual(got, []string{"identity"}) {
		t.Fatal(got, after.Active)
	}
}

func TestRootFromEnvironmentIsHonouredOnlyOutsideRootProduction(t *testing.T) {
	env := func(values map[string]string) func(string) (string, bool) {
		return func(key string) (string, bool) { value, ok := values[key]; return value, ok }
	}
	relocated := map[string]string{"NAS_OPERATION_ROOT": "/tmp/elsewhere"}
	testMode := map[string]string{"NAS_OPERATION_ROOT": "/tmp/elsewhere", "NAS_STATE_ALLOW_UNPRIVILEGED": "1"}
	for _, tc := range []struct {
		name string
		env  map[string]string
		euid int
		want string
	}{
		{"root ignores the override", relocated, 0, ProductionRoot},
		{"root honours explicit test mode", testMode, 0, "/tmp/elsewhere"},
		{"operator may relocate", relocated, 1000, "/tmp/elsewhere"},
		{"empty means the working directory", map[string]string{"NAS_OPERATION_ROOT": ""}, 1000, "."},
		{"unset", nil, 0, ProductionRoot},
		{"test mode without a path", map[string]string{"NAS_STATE_ALLOW_UNPRIVILEGED": "1"}, 0, ProductionRoot},
	} {
		if got := rootFromEnv(env(tc.env), tc.euid); got != tc.want {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}

type bareInfo struct{ fs.FileInfo }

func (bareInfo) Sys() any { return nil }

func TestProductionRootMustBeTheTmpfilesDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, os.ModeSetgid|0o770); err != nil {
		t.Skip("cannot set the setgid bit here")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	group := func(string) (*user.Group, error) { return &user.Group{Gid: strconv.Itoa(os.Getegid())}, nil }
	if os.Geteuid() == 0 {
		if err := requireTrustedRoot(info, group); err != nil {
			t.Fatal(err)
		}
	} else if err := requireTrustedRoot(info, group); err == nil || !strings.Contains(err.Error(), "root:nas-operations") {
		t.Fatalf("a directory owned by the operator was trusted: %v", err)
	}
	if err := requireTrustedRoot(info, func(string) (*user.Group, error) { return nil, errors.New("absent") }); err == nil {
		t.Fatal("a missing group was accepted")
	}
	if err := requireTrustedRoot(info, func(string) (*user.Group, error) { return &user.Group{Gid: "x"}, nil }); err == nil {
		t.Fatal("a malformed gid was accepted")
	}
	if err := requireTrustedRoot(bareInfo{info}, group); err == nil {
		t.Fatal("unknown ownership was accepted")
	}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Lstat(dir)
	if err := requireTrustedRoot(info, group); err == nil {
		t.Fatal("a directory without setgid was accepted")
	}
}

func TestAnOperationIsInTheAuditLog(t *testing.T) {
	if testing.Short() {
		t.Skip("the Nix sandbox refuses the setgid bit of the lock directory")
	}
	setup(t)
	t.Setenv("NAS_AUDIT_ROOT", t.TempDir())
	failure := errors.New("x")
	options := Options{Target: "tank", Record: true}
	if err := WithOperation("disks", []string{"storage"}, options, func(ActiveOperation) error { return failure }); err != failure {
		t.Fatal(err)
	}
	// Work that ends without a result, such as by a panic, is not a success.
	operation, err := Acquire("disks", []string{"storage"}, options)
	if err != nil {
		t.Fatal(err)
	}
	operation.Release()
	history, err := audit.Read(10)
	if err != nil || len(history.Events) != 2 || history.Events[0].Outcome != audit.Unknown ||
		history.Events[1].Outcome != audit.Failed || history.Events[1].Target != "tank" {
		t.Fatalf("%+v %v", history, err)
	}
}
