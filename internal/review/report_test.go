package review

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestWriteReportFormats(t *testing.T) {
	model, err := Load(samplePath("exposed.northwind.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	report := Analyze(model)

	tests := []struct {
		format string
		want   string
	}{
		{format: FormatText, want: "domain-exposure-review"},
		{format: FormatJSON, want: `"finding_count"`},
		{format: FormatMarkdown, want: "# Domain exposure review"},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteReport(&buf, report, tt.format); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(buf.String(), tt.want) {
				t.Fatalf("output missing %q:\n%s", tt.want, buf.String())
			}
			if tt.format == FormatJSON {
				var decoded Report
				if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
					t.Fatal(err)
				}
				if decoded.FindingCount != report.FindingCount {
					t.Fatalf("json finding_count = %d", decoded.FindingCount)
				}
			}
		})
	}
}

func TestWriteReportRejectsUnknownFormat(t *testing.T) {
	err := WriteReport(&bytes.Buffer{}, Report{}, "xml")
	if err == nil {
		t.Fatal("expected error")
	}
}
