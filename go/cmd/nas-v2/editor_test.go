package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWritingDesiredStateRequiresTheRevisionOfAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "services.yaml")
	effective := map[string]any{"schemaVersion": 3, "services": map[string]any{}}
	first, second := []byte("schemaVersion: 3\nservices: {}\n"), []byte("schemaVersion: 3\nservices: {}\ngeneration: 2\n")

	if _, err := writeDesiredState(path, "", first, effective); err != nil {
		t.Fatalf("an absent authority is created without a revision: %v", err)
	}
	if _, err := writeDesiredState(path, "", second, effective); err == nil || !strings.Contains(err.Error(), "revision is required") {
		t.Fatalf("an existing authority was replaced without a revision: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(first) {
		t.Fatalf("authority changed: %q", got)
	}
	if _, err := writeDesiredState(path, strings.Repeat("0", 64), second, effective); err == nil || !strings.Contains(err.Error(), "revision conflict") {
		t.Fatalf("%v", err)
	}
	result, err := writeDesiredState(path, desiredRevision(first), second, effective)
	if err != nil || result["revision"] != desiredRevision(second) {
		t.Fatalf("%v %v", result, err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(second) {
		t.Fatalf("authority not replaced: %q", got)
	}
}
