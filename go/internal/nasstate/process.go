package nasstate

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

type commandRunner func(argv []string, timeout time.Duration) (nascommon.CommandResult, error)

func (m *Manager) defaultRunner(argv []string, timeout time.Duration) (nascommon.CommandResult, error) {
	return nascommon.RunCommand(argv, nascommon.RunOptions{Timeout: timeout, MaxOutputBytes: int(m.cfg.CommandOutputLimit)})
}

// run executes argv with the manager's runner; a timeout becomes a StateError.
func (m *Manager) run(argv []string, timeout time.Duration) (nascommon.CommandResult, error) {
	result, err := m.runner(argv, timeout)
	if err != nil {
		return result, causedErrorf(err, "Unable to run command %s: %v", argv[0], err)
	}
	if result.ReturnCode == 124 && result.Stderr == "Command timed out" {
		return result, stateErrorf("Command timed out: %s", argv[0])
	}
	return result, nil
}

type boundedBuffer struct {
	mu    sync.Mutex
	data  []byte
	limit int
	total int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += len(p)
	if room := b.limit - len(b.data); room > 0 {
		b.data = append(b.data, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// runToPrivateFile runs argv with stdout streamed into a new 0600 file that
// is removed again on any failure.
func (m *Manager) runToPrivateFile(argv []string, target string, timeout time.Duration) (code int, err error) {
	// #nosec G304 -- capture output is created exclusively in private state staging.
	output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, causedErrorf(err, "Unable to create private command output: %s", target)
	}
	defer func() {
		if closeErr := output.Close(); err == nil {
			err = closeErr
		}
		if err != nil || code != 0 {
			_ = os.Remove(target)
		}
	}()
	return m.runStreams(argv, nil, output, timeout)
}

// runStreams runs argv in its own session with the given stdin and stdout
// and a bounded stderr; on timeout the whole session is terminated.
func (m *Manager) runStreams(argv []string, stdin io.Reader, stdout io.Writer, timeout time.Duration) (int, error) {
	stderr := &boundedBuffer{limit: int(m.cfg.CommandOutputLimit)}
	// #nosec G204 -- database tools come from fixed defaults or root-owned command configuration.
	command := exec.Command(argv[0], argv[1:]...)
	command.Stdin, command.Stdout, command.Stderr = stdin, stdout, stderr
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return 0, causedErrorf(err, "Unable to run command %s: %v", argv[0], err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case <-done:
	case <-time.After(timeout):
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
			<-done
		}
		return 0, stateErrorf("Command timed out: %s", argv[0])
	}
	return command.ProcessState.ExitCode(), nil
}

func databaseCommand(raw *string, variable string, fallback []string, placeholder, value string) ([]string, error) {
	command := fallback
	if raw != nil {
		var parsed []string
		if err := decodeStrict([]byte(*raw), &parsed); err != nil {
			return nil, causedErrorf(err, "%s must be a JSON command array", variable)
		}
		if len(parsed) == 0 {
			return nil, stateErrorf("%s must be a nonempty JSON command array", variable)
		}
		for _, item := range parsed {
			if item == "" {
				return nil, stateErrorf("%s must be a nonempty JSON command array", variable)
			}
		}
		command = parsed
	}
	result := make([]string, len(command))
	for index, item := range command {
		if item == placeholder {
			item = value
		}
		result[index] = item
	}
	return result, nil
}

func (m *Manager) dumpDatabase(target string) error {
	command, err := databaseCommand(m.cfg.PGDumpCommand, "NAS_STATE_PG_DUMP_COMMAND", []string{
		"runuser", "-u", "postgres", "--", "pg_dump", "--format=custom", "--no-owner", "authentik",
	}, "{output}", "/dev/stdout")
	if err != nil {
		return err
	}
	code, err := m.runToPrivateFile(command, target, 1800*time.Second)
	if err != nil {
		return err
	}
	if code != 0 {
		return stateErrorf("Authentik database export failed")
	}
	return nil
}

func (m *Manager) restoreDatabase(source string) error {
	command, err := databaseCommand(m.cfg.PGRestoreCommand, "NAS_STATE_PG_RESTORE_COMMAND", []string{
		"runuser", "-u", "postgres", "--", "pg_restore", "--clean", "--if-exists", "--no-owner", "--dbname=authentik",
	}, "__nas_state_no_input__", "")
	if err != nil {
		return err
	}
	// pg_restore cannot read the staged payload from the runtime root by path,
	// so the payload is streamed on stdin.
	payload, err := openNoFollow(source)
	if err != nil {
		return err
	}
	defer payload.Close()
	code, err := m.runStreams(command, payload, io.Discard, 1800*time.Second)
	if err != nil {
		return err
	}
	if code != 0 {
		return stateErrorf("Authentik database restore failed; rollback is required")
	}
	return nil
}

// databaseComparisonDigest hashes a normalized logical dump for meaningful
// database drift detection.
func (m *Manager) databaseComparisonDigest() (digest string, err error) {
	temporary, cleanup, err := m.stateTempDir("nas-state-db-compare.")
	if err != nil {
		return "", err
	}
	defer cleanup()
	output := temporary + "/authentik.sql"
	command, err := databaseCommand(m.cfg.PGCompareCommand, "NAS_STATE_PG_COMPARE_COMMAND", []string{
		"runuser", "-u", "postgres", "--", "pg_dump", "--format=plain", "--no-owner", "--no-privileges",
		"--inserts", "--rows-per-insert=1", "authentik",
	}, "{output}", "/dev/stdout")
	if err != nil {
		return "", err
	}
	code, err := m.runToPrivateFile(command, output, 1800*time.Second)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", stateErrorf("Authentik database comparison export failed")
	}
	// #nosec G304 -- output is an exclusively created file in private comparison staging.
	file, err := os.Open(output)
	if err != nil {
		return "", causedErrorf(err, "Authentik comparison dump is unavailable")
	}
	defer file.Close()
	sum := sha256.New()
	reader := bufio.NewReader(file)
	for {
		line, readErr := reader.ReadString('\n')
		if line != "" && !hasAnyPrefix(line, "-- Dumped from", "-- Dumped by", "-- Started on", "-- Completed on") {
			sum.Write([]byte(strings.ToValidUTF8(strings.TrimRightFunc(line, unicode.IsSpace), "�")))
			sum.Write([]byte("\n"))
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return "", causedErrorf(readErr, "Authentik comparison dump is unavailable")
		}
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func hasAnyPrefix(text string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}
