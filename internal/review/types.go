package review

import "time"

// Snapshot is the on-disk JSON document. Timestamps stay strings until validation
// so parse errors can name the field that failed.
type Snapshot struct {
	SnapshotAt              string                  `json:"snapshot_at"`
	Organization            Organization            `json:"organization"`
	OwnedDomains            []string                `json:"owned_domains"`
	DNS                     map[string]DNSRecords   `json:"dns"`
	Registration            map[string]Registration `json:"registration"`
	CertificateTransparency []CTEntry               `json:"certificate_transparency"`
	Inventory               Inventory               `json:"inventory"`
	LookalikeCandidates     []LookalikeCandidate    `json:"lookalike_candidates"`
}

// Organization identifies the fictional owner of the primary domain.
type Organization struct {
	Name          string `json:"name"`
	PrimaryDomain string `json:"primary_domain"`
}

// DNSRecords holds the record types this review understands.
type DNSRecords struct {
	A     []string    `json:"a,omitempty"`
	AAAA  []string    `json:"aaaa,omitempty"`
	CNAME []string    `json:"cname,omitempty"`
	MX    []MXRecord  `json:"mx,omitempty"`
	TXT   []string    `json:"txt,omitempty"`
	NS    []string    `json:"ns,omitempty"`
	CAA   []CAARecord `json:"caa,omitempty"`
}

// MXRecord is a mail exchanger and its priority.
type MXRecord struct {
	Priority int    `json:"priority"`
	Host     string `json:"host"`
}

// CAARecord is one Certification Authority Authorization entry.
type CAARecord struct {
	Flags int    `json:"flags"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

// Registration is the snapshot's view of a domain's registration record.
type Registration struct {
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Registrar string `json:"registrar,omitempty"`
}

// CTEntry is one certificate transparency log observation.
type CTEntry struct {
	LoggedAt string   `json:"logged_at"`
	Issuer   string   `json:"issuer"`
	Names    []string `json:"names"`
}

// Inventory is the organization's known-asset list.
type Inventory struct {
	Hosts []InventoryHost `json:"hosts"`
}

// InventoryHost is one hostname the organization says it operates.
type InventoryHost struct {
	Name string `json:"name"`
	Role string `json:"role,omitempty"`
}

// LookalikeCandidate is a domain collected for comparison with owned names.
// The review does not fetch live data for these names.
type LookalikeCandidate struct {
	Domain       string   `json:"domain"`
	RegisteredAt string   `json:"registered_at,omitempty"`
	MX           []string `json:"mx,omitempty"`
	A            []string `json:"a,omitempty"`
}

// Model is a validated, normalized snapshot ready for analysis.
type Model struct {
	SnapshotAt    time.Time
	OrgName       string
	PrimaryDomain string
	Owned         map[string]struct{}
	OwnedList     []string
	DNS           map[string]DNSRecords
	Registration  map[string]parsedRegistration
	CT            []parsedCT
	Inventory     map[string]InventoryHost
	Candidates    []parsedCandidate
}

type parsedRegistration struct {
	CreatedAt time.Time
	ExpiresAt time.Time
	Registrar string
	HasExpiry bool
}

type parsedCT struct {
	LoggedAt time.Time
	Issuer   string
	Names    []string
}

type parsedCandidate struct {
	Domain       string
	RegisteredAt time.Time
	HasReg       bool
	MX           []string
	A            []string
}

// Severity ranks how strongly the snapshot supports acting on a finding.
type Severity string

const (
	SeverityHigh   Severity = "high"
	SeverityMedium Severity = "medium"
	SeverityLow    Severity = "low"
)

// Confidence is how directly the snapshot supports the finding's claim.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// Evidence is one observation drawn from a named snapshot section.
type Evidence struct {
	Source string `json:"source"`
	Detail string `json:"detail"`
}

// Finding is one review result. Limitation states what the evidence does not prove.
type Finding struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Title      string     `json:"title"`
	Subject    string     `json:"subject"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`
	Evidence   []Evidence `json:"evidence"`
	Limitation string     `json:"limitation"`
}

// Report is the deterministic analysis output.
type Report struct {
	Tool         string       `json:"tool"`
	SnapshotAt   string       `json:"snapshot_at"`
	Organization Organization `json:"organization"`
	FindingCount int          `json:"finding_count"`
	Findings     []Finding    `json:"findings"`
}
