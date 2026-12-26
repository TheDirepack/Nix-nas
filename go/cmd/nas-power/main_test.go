package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"disks"}, {"disks", "--after", "5s"}, {"disks", "--after", "1h", "sda"}, {"off"}, {"other"}} {
		var stderr strings.Builder
		if code := run(t.Context(), args, &stderr, time.Hour); code != 64 || !strings.HasPrefix(stderr.String(), "usage:") {
			t.Errorf("%q: %d %q", args, code, stderr.String())
		}
	}
	if code := run(context.Background(), []string{"off", "--until", "25:00"}, &strings.Builder{}, time.Hour); code != 1 {
		t.Error(code)
	}
}
