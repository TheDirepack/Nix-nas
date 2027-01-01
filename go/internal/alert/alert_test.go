package alert

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

type sent struct {
	Topic, Title, Message string
	Priority              int
}

// nas is a Sender with a stand-in for ntfy.
type nas struct {
	*Sender
	t      *testing.T
	status int
	refuse string
	sent   []sent
	now    time.Time
	log    strings.Builder
}

func newNAS(t *testing.T) *nas {
	n := &nas{t: t, status: 200, now: time.Unix(1_800_000_000, 0)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message sent
		if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
			t.Errorf("ntfy: %v", err)
		}
		if user, password, _ := r.BasicAuth(); r.URL.Path != "/" || user != "admin" || password != `pass\"word` || message.Topic != "topic" {
			t.Errorf("ntfy: %s %s %s %+v", r.URL, user, password, message)
		}
		if n.refuse != "" && strings.Contains(message.Title, n.refuse) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if n.status == 200 {
			n.sent = append(n.sent, message)
		}
		w.WriteHeader(n.status)
	}))
	t.Cleanup(server.Close)
	n.Sender = NewSender(filepath.Join(t.TempDir(), "queue"), t.TempDir(), server.URL)
	n.Now = func() time.Time { return n.now }
	n.Stderr = &n.log
	n.unlock("topic\n")
	return n
}

func (n *nas) unlock(topic string) {
	n.t.Helper()
	for name, value := range map[string]string{"ntfy-topic": topic, "ntfy-admin-password": `pass\"word`} {
		if err := os.WriteFile(filepath.Join(n.Secrets, name), []byte(value), 0o600); err != nil {
			n.t.Fatal(err)
		}
	}
}

func (n *nas) waiting() int {
	found, _ := filepath.Glob(filepath.Join(n.Directory, "*.alert"))
	return len(found)
}

func (n *nas) must(err error) {
	n.t.Helper()
	if err != nil {
		n.t.Fatal(err)
	}
}

func (n *nas) titles() []string {
	titles := make([]string, 0, len(n.sent))
	for _, message := range n.sent {
		titles = append(titles, message.Title)
	}
	n.sent = nil
	return titles
}

func TestAlertsWaitUntilNtfyTakesThem(t *testing.T) {
	n := newNAS(t)
	n.must(os.Remove(filepath.Join(n.Secrets, "ntfy-topic")))
	n.must(n.Add(Message{"Disk failed", "See the pool.", Urgent}))
	n.must(n.Flush())
	if n.waiting() != 1 || !errors.Is(n.Post(Message{Title: "x"}), ErrLocked) {
		t.Fatal("an alert of a locked NAS must wait")
	}
	n.unlock("topic")
	n.status = 503
	n.now = n.now.Add(time.Second)
	n.must(n.Add(Message{"Ä second one", strings.Repeat("ä", 4000), High}))
	if n.Flush() == nil || n.waiting() != 2 || len(n.sent) != 0 {
		t.Fatal("an alert must wait for a broken ntfy")
	}
	n.status = 200
	n.must(n.Flush())
	n.must(n.Flush())
	if n.waiting() != 0 || len(n.sent) != 2 || n.sent[0].Priority != Urgent || !strings.HasPrefix(n.sent[0].Message, "See the pool. (at 20") {
		t.Fatalf("%+v", n.sent)
	}
	if text := n.sent[1].Message; len(text) > 3500 || !strings.Contains(text, "ä… (at ") {
		t.Fatalf("long text: %d bytes", len(text))
	}
}

func TestOneBadAlertDoesNotStopTheOthers(t *testing.T) {
	n := newNAS(t)
	n.refuse = "Poison"
	for _, title := range []string{"Poison", "Healthy"} {
		n.now = n.now.Add(time.Second)
		n.must(n.Add(Message{title, "", High}))
	}
	n.must(os.WriteFile(filepath.Join(n.Directory, "0.cut.alert"), nil, 0o600))
	n.must(n.Flush())
	if got := n.titles(); !slices.Equal(got, []string{"Healthy"}) || n.waiting() != 0 || !strings.Contains(n.log.String(), "HTTP status 400") {
		t.Fatalf("%v %s", got, n.log.String())
	}
	for _, title := range []string{"", "two\r\nlines", "Escape \x1b[2J", strings.Repeat("a", 201)} {
		if err := n.Add(Message{Title: title}); !errors.Is(err, ErrTitle) {
			t.Errorf("%q: %v", title, err)
		}
	}
}

func TestAFullQueueKeepsBothEnds(t *testing.T) {
	n := newNAS(t)
	n.must(os.MkdirAll(n.Directory, 0o700))
	for index := range maxWaiting + 3 {
		raw, _ := json.Marshal(Message{Title: string(rune('a' + index/(maxWaiting/2)))})
		n.must(os.WriteFile(filepath.Join(n.Directory, time.Unix(int64(index), 0).UTC().Format("150405")+".x.alert"), raw, 0o600))
	}
	n.must(n.Flush())
	if got := n.titles(); len(got) != maxWaiting || got[0] != "a" || got[maxWaiting-1] != "c" {
		t.Fatalf("%d alerts, last %v", len(got), got[len(got)-1])
	}
}

func TestAnAlertIsStoredWhileAnotherProcessDelivers(t *testing.T) {
	n := newNAS(t)
	release, err := n.lock()
	n.must(err)
	n.must(n.Add(Message{"Waiting", "", High}))
	if n.waiting() != 1 {
		t.Fatal("the alert was not stored")
	}
	file, err := os.OpenFile(filepath.Join(n.Directory, "lock"), os.O_RDWR, 0)
	n.must(err)
	defer func() { _ = file.Close() }()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("the lock is free: %v", err)
	}
	release()
}
