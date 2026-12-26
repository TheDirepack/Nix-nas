package cockpitapi

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/audit"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

func TestTheDownloadedDatabaseIsRecorded(t *testing.T) {
	directory := t.TempDir()
	database, record := filepath.Join(directory, "NAS.kdbx"), filepath.Join(directory, "copy.json")
	if err := os.WriteFile(database, []byte("encrypted\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	answer, err := New(Config{Database: database, DatabaseCopy: record}).DatabaseCopy()
	if err != nil || answer["name"] != "NAS.kdbx" || answer["content"] != base64.StdEncoding.EncodeToString([]byte("encrypted\x00")) {
		t.Fatalf("%v, %v", answer, err)
	}
	if _, current, err := backupstatus.LastDatabaseCopy(database, record); err != nil || !current {
		t.Fatalf("current %v: %v", current, err)
	}
}

func TestOnlyACertificateIsHandedOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.crt")
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")})
	for _, test := range []struct {
		file []byte
		want any
	}{
		{append(certificate, key...), base64.StdEncoding.EncodeToString(certificate)},
		{key, nil},
		{[]byte("a secret"), nil},
	} {
		if err := os.WriteFile(path, test.file, 0o600); err != nil {
			t.Fatal(err)
		}
		answer, err := New(Config{CACertificate: path}).CACertificate()
		if answer["content"] != test.want || (err == nil) != (test.want != nil) {
			t.Errorf("%q: %v, %v", test.file, answer, err)
		}
	}
}

func TestTheChangesOfTheNASDoNotNeedAuthentik(t *testing.T) {
	a := New(Config{})
	a.Changes = func() (audit.History, error) { return audit.History{Events: []audit.Event{{ID: "a"}}}, nil }
	answer := nascommon.CommandResult{ReturnCode: 1, Stderr: "locked"}
	a.Runner = func([]string, nascommon.RunOptions) (nascommon.CommandResult, error) { return answer, nil }
	view, err := a.Audit()
	if err != nil || len(view.Events) != 1 || !strings.Contains(string(view.Authentik), "locked") {
		t.Fatalf("%+v %v", view, err)
	}
	answer = nascommon.CommandResult{Stdout: `{"events":[]}`}
	if view, err = a.Audit(); err != nil || string(view.Authentik) != answer.Stdout {
		t.Fatalf("%+v %v", view, err)
	}
	a.Changes = func() (audit.History, error) { return audit.History{}, errors.New("damaged") }
	if _, err = a.Audit(); err == nil {
		t.Fatal("a log that cannot be read looks empty")
	}
}
