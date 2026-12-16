package main

import (
	"context"
	"strings"
	"testing"
)

func TestExecute(t *testing.T) {
	for _, tt := range []struct {
		input string
		want  string
	}{
		{`{"bundle":{}}`, ""},
		{`{}`, "expected one"},
		{`{"bundle":{},"storage":[]}`, "expected one"},
		{`{"bundle":{},"unexpected":0}`, "unknown field"},
		{`{"bundle":{}} {}`, "unexpected data"},
		{`{"bundle":{"changed":["missing"]}}`, "changed while preparing"},
	} {
		t.Run(tt.input, func(t *testing.T) {
			err := execute(context.Background(), strings.NewReader(tt.input))
			if tt.want == "" && err == nil {
				return
			}
			if err == nil || tt.want == "" || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("wanted %q, got %v", tt.want, err)
			}
		})
	}
}

func TestRunArgumentAndErrorContracts(t *testing.T) {
	for _, tt := range []struct {
		args    []string
		input   string
		status  int
		message string
	}{
		{[]string{"--help"}, "", 0, "usage:"},
		{[]string{"--unexpected"}, `{"bundle":{}}`, 2, "usage:"},
		{nil, "not JSON", 1, "invalid character"},
		{nil, `{"bundle":{}}`, 0, ""},
	} {
		var output strings.Builder
		status := runApplyWorker(context.Background(), tt.args, strings.NewReader(tt.input), &output, &output)
		if status != tt.status || !strings.Contains(output.String(), tt.message) {
			t.Errorf("args %v, got status %d and %q", tt.args, status, output.String())
		}
	}
}
