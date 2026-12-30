package review

import (
	"strings"
	"testing"
	"time"
)

func TestAnalyzeCleanSampleHasNoFindings(t *testing.T) {
	model, err := Load(samplePath("clean.northwind.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	report := Analyze(model)
	if report.FindingCount != 0 {
		t.Fatalf("clean sample produced %d findings: %+v", report.FindingCount, report.Findings)
	}
}

func TestAnalyzeExposedSample(t *testing.T) {
	model, err := Load(samplePath("exposed.northwind.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	report := Analyze(model)
	got := findingIndex(report)

	want := map[string]struct {
		severity   Severity
		confidence Confidence
	}{
		"lookalike/northw1nd.example":                    {SeverityHigh, ConfidenceHigh},
		"lookalike/northwind-login.test":                 {SeverityHigh, ConfidenceMedium},
		"lookalike/northwnid.example":                    {SeverityMedium, ConfidenceHigh},
		"unexpected-subdomain/old-vpn.northwind.example": {SeverityHigh, ConfidenceMedium},
		"unexpected-subdomain/staging.northwind.example": {SeverityMedium, ConfidenceMedium},
		"dangling-cname/assets.northwind.example":        {SeverityHigh, ConfidenceMedium},
		"email-spf/northwind.example":                    {SeverityLow, ConfidenceHigh},
		"email-dmarc/northwind.example":                  {SeverityMedium, ConfidenceHigh},
		"caa-missing/northwind.example":                  {SeverityLow, ConfidenceHigh},
	}
	for id, expect := range want {
		f, ok := got[id]
		if !ok {
			t.Errorf("missing finding %s", id)
			continue
		}
		if f.Severity != expect.severity {
			t.Errorf("%s severity = %s, want %s", id, f.Severity, expect.severity)
		}
		if f.Confidence != expect.confidence {
			t.Errorf("%s confidence = %s, want %s", id, f.Confidence, expect.confidence)
		}
		if f.Limitation == "" {
			t.Errorf("%s missing limitation", id)
		}
		if len(f.Evidence) == 0 {
			t.Errorf("%s missing evidence", id)
		}
	}
	if _, ok := got["lookalike/northwind.test"]; ok {
		t.Error("owned lookalike candidate should be skipped")
	}
	if _, ok := got["lookalike/unrelated-vendor.example"]; ok {
		t.Error("unrelated candidate should not match")
	}
	if report.FindingCount != len(want) {
		t.Errorf("finding count = %d, want %d (%v)", report.FindingCount, len(want), ids(report))
	}
}

func TestAnalyzeMailSample(t *testing.T) {
	model, err := Load(samplePath("mail.harbor.test.json"))
	if err != nil {
		t.Fatal(err)
	}
	report := Analyze(model)
	got := findingIndex(report)
	if _, ok := got["email-spf/harbor.test"]; !ok {
		t.Fatal("expected permissive SPF finding")
	}
	if got["email-spf/harbor.test"].Severity != SeverityHigh {
		t.Fatalf("SPF severity = %s", got["email-spf/harbor.test"].Severity)
	}
	if _, ok := got["email-dmarc/harbor.test"]; !ok {
		t.Fatal("expected missing DMARC finding")
	}
	if _, ok := got["lookalike/harbor-support.test"]; !ok {
		t.Fatal("expected added-words lookalike")
	}
	if got["lookalike/harbor-support.test"].Severity != SeverityMedium {
		t.Fatalf("old lookalike without MX should stay medium, got %s", got["lookalike/harbor-support.test"].Severity)
	}
}

func TestLookalikeAgeUsesSnapshotTimestamp(t *testing.T) {
	model, err := Parse([]byte(`{
		"snapshot_at": "2026-06-15T12:00:00Z",
		"organization": {"name": "Northwind Traders", "primary_domain": "northwind.example"},
		"owned_domains": ["northwind.example"],
		"dns": {
			"northwind.example": {
				"a": ["192.0.2.10"],
				"txt": ["v=spf1 -all"],
				"caa": [{"flags": 0, "tag": "issue", "value": "ca.example"}]
			},
			"_dmarc.northwind.example": {"txt": ["v=DMARC1; p=reject"]}
		},
		"inventory": {"hosts": [{"name": "northwind.example"}]},
		"lookalike_candidates": [
			{"domain": "northw1nd.example", "registered_at": "2026-03-17T12:00:00Z"}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	report := Analyze(model)
	if report.FindingCount != 1 {
		t.Fatalf("findings = %d, want 1", report.FindingCount)
	}
	f := report.Findings[0]
	if f.Severity != SeverityHigh {
		t.Fatalf("90-day-old registration should be recent, severity = %s", f.Severity)
	}
	if !strings.Contains(f.Evidence[2].Detail, "90 days before snapshot_at") {
		t.Fatalf("evidence did not measure age against snapshot: %s", f.Evidence[2].Detail)
	}

	model.Candidates[0].RegisteredAt = time.Date(2026, 3, 16, 12, 0, 0, 0, time.UTC)
	report = Analyze(model)
	if report.Findings[0].Severity != SeverityMedium {
		t.Fatalf("91-day-old registration should not be recent, severity = %s", report.Findings[0].Severity)
	}
}

func TestAnalyzeIsDeterministic(t *testing.T) {
	model, err := Load(samplePath("exposed.northwind.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	first := FormatTextReport(Analyze(model))
	for i := 0; i < 5; i++ {
		if got := FormatTextReport(Analyze(model)); got != first {
			t.Fatal("text report changed between runs")
		}
	}
}

func TestSPFAndDMARCPolicies(t *testing.T) {
	tests := []struct {
		name      string
		spf       string
		dmarc     string
		wantSPF   Severity
		wantDMARC Severity
		spfTitle  string
	}{
		{name: "fail and reject", spf: "v=spf1 mx -all", dmarc: "v=DMARC1; p=reject"},
		{name: "softfail and none", spf: "v=spf1 mx ~all", dmarc: "v=DMARC1; p=none", wantSPF: SeverityLow, wantDMARC: SeverityMedium, spfTitle: "SPF softfail policy"},
		{name: "plus all", spf: "v=spf1 +all", dmarc: "v=DMARC1; p=quarantine", wantSPF: SeverityHigh, spfTitle: "Permissive SPF policy"},
		{name: "bare all", spf: "v=spf1 all", dmarc: "v=DMARC1; p=quarantine", wantSPF: SeverityHigh, spfTitle: "Permissive SPF policy"},
		{name: "missing all", spf: "v=spf1 mx", dmarc: "v=DMARC1; p=quarantine", wantSPF: SeverityMedium, spfTitle: "SPF record has no all mechanism"},
		{name: "spf10 is not spf1", spf: "v=spf10 -all", dmarc: "v=DMARC1; p=reject", wantSPF: SeverityHigh, spfTitle: "Missing SPF record"},
		{name: "dmarc10 is not dmarc1", spf: "v=spf1 -all", dmarc: "v=DMARC10; p=reject", wantDMARC: SeverityHigh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			model, err := Parse([]byte(`{
				"snapshot_at": "2026-06-15T12:00:00Z",
				"organization": {"name": "Northwind Traders", "primary_domain": "northwind.example"},
				"owned_domains": ["northwind.example"],
				"dns": {
					"northwind.example": {
						"txt": ["` + tt.spf + `"],
						"caa": [{"flags": 0, "tag": "issue", "value": "ca.example"}]
					},
					"_dmarc.northwind.example": {"txt": ["` + tt.dmarc + `"]}
				},
				"inventory": {"hosts": []},
				"lookalike_candidates": []
			}`))
			if err != nil {
				t.Fatal(err)
			}
			got := findingIndex(Analyze(model))
			if tt.wantSPF == "" {
				if _, ok := got["email-spf/northwind.example"]; ok {
					t.Fatal("did not expect SPF finding")
				}
			} else {
				f, ok := got["email-spf/northwind.example"]
				if !ok {
					t.Fatal("missing SPF finding")
				}
				if f.Severity != tt.wantSPF || f.Title != tt.spfTitle {
					t.Fatalf("SPF finding = %+v", f)
				}
			}
			if tt.wantDMARC == "" {
				if _, ok := got["email-dmarc/northwind.example"]; ok {
					t.Fatal("did not expect DMARC finding")
				}
			} else {
				f, ok := got["email-dmarc/northwind.example"]
				if !ok {
					t.Fatal("missing DMARC finding")
				}
				if f.Severity != tt.wantDMARC {
					t.Fatalf("DMARC severity = %s", f.Severity)
				}
			}
		})
	}
}

func TestVersionTokenBoundaries(t *testing.T) {
	tests := []struct {
		record  string
		version string
		want    bool
	}{
		{record: "v=spf1 -all", version: "v=spf1", want: true},
		{record: "V=SPF1 mx -all", version: "v=spf1", want: true},
		{record: "v=spf1", version: "v=spf1", want: true},
		{record: "v=spf10 -all", version: "v=spf1", want: false},
		{record: "v=spf1foo -all", version: "v=spf1", want: false},
		{record: "v=DMARC1; p=reject", version: "v=dmarc1", want: true},
		{record: "v=DMARC1 ; p=reject", version: "v=dmarc1", want: true},
		{record: "v=DMARC10; p=reject", version: "v=dmarc1", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.record, func(t *testing.T) {
			if got := hasVersionToken(tt.record, tt.version); got != tt.want {
				t.Fatalf("hasVersionToken(%q, %q) = %v, want %v", tt.record, tt.version, got, tt.want)
			}
		})
	}
}

func TestLongCNAMEChainWithAddressIsNotDangling(t *testing.T) {
	model, err := Parse([]byte(`{
		"snapshot_at": "2026-06-15T12:00:00Z",
		"organization": {"name": "Northwind Traders", "primary_domain": "northwind.example"},
		"owned_domains": ["northwind.example"],
		"dns": {
			"northwind.example": {
				"a": ["192.0.2.10"],
				"txt": ["v=spf1 -all"],
				"caa": [{"flags": 0, "tag": "issue", "value": "ca.example"}]
			},
			"_dmarc.northwind.example": {"txt": ["v=DMARC1; p=reject"]},
			"alias0.northwind.example": {"cname": ["alias1.northwind.example"]},
			"alias1.northwind.example": {"cname": ["alias2.northwind.example"]},
			"alias2.northwind.example": {"cname": ["alias3.northwind.example"]},
			"alias3.northwind.example": {"cname": ["alias4.northwind.example"]},
			"alias4.northwind.example": {"cname": ["alias5.northwind.example"]},
			"alias5.northwind.example": {"cname": ["alias6.northwind.example"]},
			"alias6.northwind.example": {"cname": ["alias7.northwind.example"]},
			"alias7.northwind.example": {"cname": ["alias8.northwind.example"]},
			"alias8.northwind.example": {"cname": ["alias9.northwind.example"]},
			"alias9.northwind.example": {"cname": ["origin.northwind.example"]},
			"origin.northwind.example": {"a": ["192.0.2.20"]}
		},
		"inventory": {"hosts": [
			{"name": "northwind.example"},
			{"name": "alias0.northwind.example"},
			{"name": "alias1.northwind.example"},
			{"name": "alias2.northwind.example"},
			{"name": "alias3.northwind.example"},
			{"name": "alias4.northwind.example"},
			{"name": "alias5.northwind.example"},
			{"name": "alias6.northwind.example"},
			{"name": "alias7.northwind.example"},
			{"name": "alias8.northwind.example"},
			{"name": "alias9.northwind.example"},
			{"name": "origin.northwind.example"}
		]},
		"lookalike_candidates": []
	}`))
	if err != nil {
		t.Fatal(err)
	}
	got := findingIndex(Analyze(model))
	if _, ok := got["dangling-cname/alias0.northwind.example"]; ok {
		t.Fatal("complete CNAME chain longer than eight hops should not be reported as dangling")
	}
}

func TestCNAMECycleIsDangling(t *testing.T) {
	model, err := Parse([]byte(`{
		"snapshot_at": "2026-06-15T12:00:00Z",
		"organization": {"name": "Northwind Traders", "primary_domain": "northwind.example"},
		"owned_domains": ["northwind.example"],
		"dns": {
			"northwind.example": {
				"a": ["192.0.2.10"],
				"txt": ["v=spf1 -all"],
				"caa": [{"flags": 0, "tag": "issue", "value": "ca.example"}]
			},
			"_dmarc.northwind.example": {"txt": ["v=DMARC1; p=reject"]},
			"loop-a.northwind.example": {"cname": ["loop-b.northwind.example"]},
			"loop-b.northwind.example": {"cname": ["loop-a.northwind.example"]}
		},
		"inventory": {"hosts": [
			{"name": "northwind.example"},
			{"name": "loop-a.northwind.example"},
			{"name": "loop-b.northwind.example"}
		]},
		"lookalike_candidates": []
	}`))
	if err != nil {
		t.Fatal(err)
	}
	got := findingIndex(Analyze(model))
	if _, ok := got["dangling-cname/loop-a.northwind.example"]; !ok {
		t.Fatal("CNAME cycle should be reported as a dangling candidate")
	}
}

func findingIndex(report Report) map[string]Finding {
	out := make(map[string]Finding, len(report.Findings))
	for _, f := range report.Findings {
		out[f.ID] = f
	}
	return out
}

func ids(report Report) []string {
	out := make([]string, 0, len(report.Findings))
	for _, f := range report.Findings {
		out = append(out, f.ID)
	}
	return out
}
