package oplock

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func holdBackup(t *testing.T) *os.File {
	t.Helper()
	file, err := HoldForBackup(context.Background(), func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func fastPoll(t *testing.T) {
	t.Helper()
	previous := backupPoll
	backupPoll = 5 * time.Millisecond
	t.Cleanup(func() { backupPoll = previous })
}

func TestOnlyAnOperationThatReplacesStateExcludesABackup(t *testing.T) {
	setup(t)
	fastPoll(t)
	backup := holdBackup(t)
	second := holdBackup(t)
	acquire(t, "managed-services", "runtime").Release()
	acquire(t, "nas-secrets:stop", "secrets", "runtime").Release()
	export, err := Acquire("state-export", []string{"appliance"}, Options{OnlyReads: true})
	if err != nil {
		t.Fatal(err)
	}
	export.Release()
	for _, class := range []string{"appliance", "update", "state", "first-start"} {
		if _, err := Acquire("change", []string{class}, Options{}); busyErr(err) == nil || !strings.Contains(err.Error(), "A backup runs") {
			t.Fatalf("%s: %v", class, err)
		}
	}
	_ = second.Close()
	_ = backup.Close()
	acquire(t, "change", "appliance")
}

// The export inside a backup needs the operation lock, so an update that waits
// for this backup must not hold it.
func TestAnUpdateWaitsForTheBackupWithoutBlockingIt(t *testing.T) {
	setup(t)
	fastPoll(t)
	backup := holdBackup(t)
	noticed := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		operation, err := Acquire("nas-update", []string{"update"}, Options{
			WaitForBackup: time.Minute, Notice: func(message string) { noticed <- message },
		})
		if err == nil {
			operation.Release()
		}
		done <- err
	}()
	if message := <-noticed; !strings.Contains(message, "running backup") {
		t.Fatal(message)
	}
	export, err := lockOperation("state-export", true)
	if err != nil {
		t.Fatal(err)
	}
	unlock(export)
	_ = export.Close()
	_ = backup.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTheWaitForABackupEnds(t *testing.T) {
	setup(t)
	fastPoll(t)
	holdBackup(t)
	_, err := Acquire("nas-update", []string{"update"}, Options{WaitForBackup: 20 * time.Millisecond})
	if busyErr(err) == nil || !strings.Contains(err.Error(), "still runs after") {
		t.Fatal(err)
	}
	if err := CheckFree("next"); err != nil {
		t.Fatalf("the operation lock is still held: %v", err)
	}
}

func TestABackupWaitsForAnUpdate(t *testing.T) {
	setup(t)
	fastPoll(t)
	update := acquire(t, "nas-update", "update")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := HoldForBackup(ctx, func(string) {}); err == nil {
		t.Fatal("a backup started during an update")
	}
	released := make(chan struct{})
	time.AfterFunc(20*time.Millisecond, func() {
		update.Release()
		close(released)
	})
	_ = holdBackup(t).Close()
	<-released
}
