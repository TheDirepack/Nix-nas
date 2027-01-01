// Package alert sends the alerts of the NAS to ntfy. Each alert is a file until ntfy
// has accepted it, so none is lost while the NAS is locked or ntfy does not run.
package alert

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

const (
	// Directory holds the waiting alerts and the present problems.
	Directory = "/var/lib/nas-alert"
	// maxWaiting limits the queue of a NAS that stays locked for a long time.
	maxWaiting = 1000
	maxTitle   = 200
	// maxText stays below the 4096 bytes from which ntfy makes an attachment.
	maxText = 3000
)

// Priorities of ntfy.
const (
	Quiet  = 2
	High   = 4
	Urgent = 5
)

// Message is one notification.
type Message struct {
	Title    string `json:"title"`
	Text     string `json:"message"`
	Priority int    `json:"priority"`
}

// ErrTitle refuses a title that could forge other text in a journal or on a phone.
var ErrTitle = errors.New("Alert titles must be one line without control characters and at most 200 characters.")

// Sender delivers alerts. Its fields are the configuration of nas-alert.
type Sender struct {
	Directory string
	// Secrets is the directory with the files ntfy-topic and ntfy-admin-password. It
	// is missing while the NAS is locked.
	Secrets string
	NtfyURL string
	Now     func() time.Time
	Stderr  io.Writer
	client  http.Client
}

// NewSender returns a sender for the ntfy of this NAS.
func NewSender(directory, secrets, ntfyURL string) *Sender {
	return &Sender{
		Directory: directory, Secrets: secrets, NtfyURL: ntfyURL, Now: time.Now, Stderr: os.Stderr,
		// No proxy: ntfy listens on the loopback.
		client: http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{}},
	}
}

// Add stores an alert, which a later Flush delivers. It does not wait for a delivery.
func (s *Sender) Add(message Message) error {
	if message.Title == "" || utf8.RuneCountInString(message.Title) > maxTitle || strings.ContainsFunc(message.Title, unicode.IsControl) {
		return ErrTitle
	}
	now := s.Now()
	message.Text = shorten(message.Text, maxText) + now.Format(" (at 2006-01-02 15:04:05)")
	raw, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Directory, 0o700); err != nil {
		return err
	}
	return statefile.WritePrivate(filepath.Join(s.Directory, fmt.Sprintf("%020d.%s.alert", now.UnixNano(), rand.Text())), raw)
}

// Flush delivers the stored alerts, the oldest first. Alerts wait without an error
// while the NAS is locked.
func (s *Sender) Flush() error {
	release, err := s.lock()
	if err != nil {
		return err
	}
	defer release()
	waiting, err := filepath.Glob(filepath.Join(s.Directory, "*.alert"))
	if err != nil {
		return err
	}
	slices.Sort(waiting)
	if excess := len(waiting) - maxWaiting; excess > 0 {
		// The first alerts name the cause, and the last ones the present state.
		fmt.Fprintf(s.Stderr, "nas-alert: %d alerts from the middle of the full queue are dropped\n", excess)
		for _, path := range waiting[maxWaiting/2 : maxWaiting/2+excess] {
			_ = os.Remove(path)
		}
		waiting = slices.Delete(waiting, maxWaiting/2, maxWaiting/2+excess)
	}
	for _, path := range waiting {
		raw, err := os.ReadFile(path) // #nosec G304 -- a file of the private queue
		if err != nil {
			return err
		}
		var message Message
		if err := json.Unmarshal(raw, &message); err != nil {
			fmt.Fprintf(s.Stderr, "nas-alert: a damaged alert is dropped: %v\n", err)
		} else if err := s.Post(message); errors.Is(err, errRefused) {
			fmt.Fprintf(s.Stderr, "nas-alert: %v. It is dropped: %s\n", err, message.Title)
		} else if errors.Is(err, ErrLocked) {
			return nil
		} else if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

var (
	// ErrLocked says that the secrets of ntfy are missing.
	ErrLocked = errors.New("the credentials of ntfy are unavailable; the NAS is locked")
	// errRefused says that ntfy will never take the alert.
	errRefused = errors.New("ntfy refused an alert")
)

// Post sends one message now and returns nil only if ntfy accepted it.
func (s *Sender) Post(message Message) error {
	topic, err := s.secret("ntfy-topic")
	if err != nil {
		return err
	}
	password, err := s.secret("ntfy-admin-password")
	if err != nil {
		return err
	}
	// The topic is a secret too, so it travels in the body and not in the address.
	body, err := json.Marshal(struct {
		Topic string `json:"topic"`
		Message
	}{topic, message})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, s.NtfyURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.SetBasicAuth("admin", password)
	response, err := s.client.Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	switch {
	case response.StatusCode/100 == 2:
		return nil
	case response.StatusCode == http.StatusBadRequest || response.StatusCode == http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w with HTTP status %d", errRefused, response.StatusCode)
	}
	return fmt.Errorf("ntfy answered with HTTP status %d", response.StatusCode)
}

func (s *Sender) secret(name string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(s.Secrets, name)) // #nosec G304 -- two fixed names
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrLocked
	}
	value := strings.TrimSuffix(string(raw), "\n")
	if err == nil && value == "" {
		err = fmt.Errorf("the secret %s is empty", name)
	}
	return value, err
}

// lock lets one process at a time deliver alerts or change the present problems.
func (s *Sender) lock() (release func(), err error) {
	if err := os.MkdirAll(s.Directory, 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(s.Directory, "lock"), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- a fixed name in the private queue
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}

// shorten cuts a text to a number of bytes between two characters.
func shorten(text string, limit int) string {
	text = strings.ToValidUTF8(text, "?")
	if len(text) <= limit {
		return text
	}
	for !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit] + "…"
}
