package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestMulticallSeparatesWorkerFromPublicCommands(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want int
	}{
		{"/bin/nas-v2", []string{"--help"}, 0},
		{"/bin/nas-v2", []string{"apply-worker"}, 2},
		{"/bin/nas-v2", []string{"exec-runner", "--help"}, 0},
		{"/bin/nas-v2", []string{"readiness", "--help"}, 0},
		{"/bin/nas-v2-apply-worker", nil, 0},
		{"/bin/nas-v2-apply-worker", []string{"readiness", "--help"}, 2},
		{"/bin/unknown", nil, 2},
	} {
		var stdout, stderr bytes.Buffer
		got := run(context.Background(), test.name, test.args, strings.NewReader(`{"bundle":{}}`), &stdout, &stderr)
		if got != test.want {
			t.Errorf("%s %v returned %d, want %d: %s", test.name, test.args, got, test.want, stderr.String())
		}
	}
}
