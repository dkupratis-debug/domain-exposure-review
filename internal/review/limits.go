package review

// Size limits keep a malformed or oversized snapshot from consuming unbounded memory.
// They are documented in the README and enforced before analysis.
const (
	MaxSnapshotBytes       = 1 << 20 // 1 MiB
	MaxOwnedDomains        = 32
	MaxDNSNames            = 256
	MaxRecordsPerType      = 32
	MaxTXTLength           = 1024
	MaxCTEntries           = 512
	MaxNamesPerCert        = 64
	MaxInventoryHosts      = 256
	MaxLookalikeCandidates = 128
	MaxStringLength        = 253
	MaxOrgNameLength       = 128
	MaxRoleLength          = 64
	MaxIssuerLength        = 256
	MaxRegistrarLength     = 128
	RecentRegistrationDays = 90
)
