package statefile

import (
	"errors"
	"testing"
)

type cleanupFailure struct{ err error }

func (c cleanupFailure) Close() error { return c.err }

func TestCloseIntoRetainsBothErrors(t *testing.T) {
	operation, closeErr := errors.New("operation"), errors.New("close")
	for _, initial := range []error{nil, operation} {
		for _, failure := range []error{nil, closeErr} {
			got := initial
			CloseInto(&got, cleanupFailure{failure})
			if errors.Is(got, operation) != (initial != nil) || errors.Is(got, closeErr) != (failure != nil) {
				t.Fatalf("closeInto(%v, %v) returned %v", initial, failure, got)
			}
		}
	}
}
