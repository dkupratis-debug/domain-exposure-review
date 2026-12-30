package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRejectsInvalidSnapshots(t *testing.T) {
	valid := `{
		"snapshot_at": "2026-06-15T12:00:00Z",
		"organization": {"name": "Northwind Traders", "primary_domain": "northwind.example"},
		"owned_domains": ["northwind.example"],
		"dns": {"northwind.example": {"a": ["192.0.2.10"]}},
		"registration": {},
		"certificate_transparency": [],
		"inventory": {"hosts": []},
		"lookalike_candidates": []
	}`

	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{name: "empty", input: "   ", wantErr: "snapshot is empty"},
		{name: "unknown field", input: strings.Replace(valid, `"lookalike_candidates": []`, `"lookalike_candidates": [], "extra": true`, 1), wantErr: "unknown field"},
		{name: "trailing data", input: valid + `{}`, wantErr: "trailing data"},
		{name: "missing snapshot_at", input: strings.Replace(valid, `"snapshot_at": "2026-06-15T12:00:00Z",`, ``, 1), wantErr: "snapshot_at is required"},
		{name: "bad timestamp", input: strings.Replace(valid, `2026-06-15T12:00:00Z`, `15 June 2026`, 1), wantErr: "snapshot_at must be RFC3339"},
		{name: "primary not owned", input: strings.Replace(valid, `"owned_domains": ["northwind.example"]`, `"owned_domains": ["other.example"]`, 1), wantErr: "owned_domains must include"},
		{name: "invalid hostname", input: strings.Replace(valid, `"primary_domain": "northwind.example"`, `"primary_domain": "northwind"`, 1), wantErr: "at least two labels"},
		{name: "invalid ipv4", input: strings.Replace(valid, `"192.0.2.10"`, `"2001:db8::10"`, 1), wantErr: "not an IPv4 address"},
		{name: "cname with a", input: `{
			"snapshot_at": "2026-06-15T12:00:00Z",
			"organization": {"name": "Northwind Traders", "primary_domain": "northwind.example"},
			"owned_domains": ["northwind.example"],
			"dns": {"www.northwind.example": {"cname": ["northwind.example"], "a": ["192.0.2.10"]}},
			"inventory": {"hosts": []},
			"lookalike_candidates": []
		}`, wantErr: "CNAME cannot be combined"},
		{name: "candidate after snapshot", input: `{
			"snapshot_at": "2026-06-15T12:00:00Z",
			"organization": {"name": "Northwind Traders", "primary_domain": "northwind.example"},
			"owned_domains": ["northwind.example"],
			"dns": {},
			"inventory": {"hosts": []},
			"lookalike_candidates": [{"domain": "northw1nd.example", "registered_at": "2026-07-01T00:00:00Z"}]
		}`, wantErr: "registered_at is after snapshot_at"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.input))
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestParseAcceptsValidSnapshot(t *testing.T) {
	model, err := Parse([]byte(`{
		"snapshot_at": "2026-06-15T12:00:00Z",
		"organization": {"name": "Northwind Traders", "primary_domain": "Northwind.Example."},
		"owned_domains": ["northwind.example"],
		"dns": {"NORTHWIND.EXAMPLE": {"a": ["192.0.2.10"], "txt": ["v=spf1 -all"]}},
		"inventory": {"hosts": [{"name": "northwind.example"}]},
		"lookalike_candidates": []
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if model.PrimaryDomain != "northwind.example" {
		t.Fatalf("primary domain = %q", model.PrimaryDomain)
	}
	if _, ok := model.DNS["northwind.example"]; !ok {
		t.Fatal("dns name was not normalized")
	}
}

func TestLoadRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.json")
	data := make([]byte, MaxSnapshotBytes+1)
	for i := range data {
		data[i] = 'a'
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("got %v, want byte limit error", err)
	}
}

func TestSampleSnapshotsLoad(t *testing.T) {
	samples := []string{
		"clean.northwind.example.json",
		"exposed.northwind.example.json",
		"mail.harbor.test.json",
	}
	for _, name := range samples {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(samplePath(name)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func samplePath(name string) string {
	return filepath.Join("..", "..", "samples", name)
}
