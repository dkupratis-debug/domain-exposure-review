package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunExitCodesAndFormats(t *testing.T) {
	clean := samplePath("clean.northwind.example.json")
	exposed := samplePath("exposed.northwind.example.json")

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "missing snapshot", args: nil, wantCode: exitError, wantStderr: "missing required -snapshot path"},
		{name: "bad format", args: []string{"-snapshot", clean, "-format", "xml"}, wantCode: exitError, wantStderr: "unsupported format"},
		{name: "missing file", args: []string{"-snapshot", "no-such-snapshot.json"}, wantCode: exitError, wantStderr: "invalid snapshot"},
		{name: "clean text", args: []string{"-snapshot", clean}, wantCode: exitOK, wantStdout: "No findings."},
		{name: "exposed text", args: []string{"-snapshot", exposed}, wantCode: exitFindings, wantStdout: "lookalike"},
		{name: "exposed json", args: []string{"-snapshot", exposed, "-format", "json"}, wantCode: exitFindings, wantStdout: `"finding_count"`},
		{name: "exposed markdown", args: []string{"-snapshot", exposed, "-format", "markdown"}, wantCode: exitFindings, wantStdout: "# Domain exposure review"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tt.wantCode, stdout.String(), stderr.String())
			}
			if tt.wantStdout != "" && !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Fatalf("stdout missing %q:\n%s", tt.wantStdout, stdout.String())
			}
			if tt.wantStderr != "" && !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Fatalf("stderr missing %q:\n%s", tt.wantStderr, stderr.String())
			}
		})
	}
}

func TestRunRejectsInvalidSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte(`{"snapshot_at":"nope"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"-snapshot", path}, &stdout, &stderr)
	if code != exitError {
		t.Fatalf("exit %d, want %d", code, exitError)
	}
	if !strings.Contains(stderr.String(), "invalid snapshot") {
		t.Fatalf("stderr = %s", stderr.String())
	}
}

func samplePath(name string) string {
	return filepath.Join("..", "..", "samples", name)
}
