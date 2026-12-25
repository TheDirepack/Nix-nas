package libvirt

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeVirsh(t *testing.T, script string) Descriptor {
	t.Helper()
	path := filepath.Join(t.TempDir(), "virsh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return Descriptor{Virsh: path, Domain: "guest", XML: "/x.xml", ShutdownTimeoutSeconds: 1}
}

func TestStoppedIsDefiniteOnly(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		stopped      bool
		fails        bool
	}{
		{"shut off", `echo "shut off"`, true, false},
		{"running", `echo running`, false, false},
		{"undefined domain", `echo "error: failed to get domain 'guest'" >&2; echo "error: Domain not found: no domain with matching name 'guest'" >&2; exit 1`, true, false},
		{"libvirtd outage", `echo "error: failed to connect to the hypervisor" >&2; echo "error: Failed to connect socket to '/var/run/libvirt/libvirt-sock': No such file or directory" >&2; exit 1`, false, true},
		{"silent failure", `exit 1`, false, true},
	} {
		stopped, err := fakeVirsh(t, tc.script).stopped(context.Background())
		if stopped != tc.stopped || (err != nil) != tc.fails {
			t.Errorf("%s: stopped=%v err=%v", tc.name, stopped, err)
		}
	}
}

func TestStopDoesNotTreatAnOutageAsStopped(t *testing.T) {
	err := fakeVirsh(t, `echo "error: failed to connect to the hypervisor" >&2; exit 1`).Stop(context.Background())
	if err == nil || !strings.Contains(err.Error(), "failed to connect") {
		t.Fatalf("%v", err)
	}
	if err := fakeVirsh(t, `echo "error: Domain not found: no domain" >&2; exit 1`).Stop(context.Background()); err != nil {
		t.Fatalf("an absent domain is stopped: %v", err)
	}
}

func TestStopPowersOffAGuestThatIgnoresTheRequest(t *testing.T) {
	log := filepath.Join(t.TempDir(), "calls")
	vm := fakeVirsh(t, `echo "$1" >> `+log+`; if [ "$1" = domstate ]; then echo running; fi`)
	if err := vm.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	if !strings.HasSuffix(string(calls), "destroy\n") {
		t.Fatalf("calls %q", calls)
	}
}
