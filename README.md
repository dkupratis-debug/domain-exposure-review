# domain-exposure-review

Offline Go CLI that reviews a local JSON snapshot of one organization's domain records and reports lookalike domains, forgotten or unexpected subdomains, dangling CNAME candidates, and weak email or certificate settings.

The tool is a defensive review aid. It does not query DNS, certificate logs, registrars, or any other network service. Ages are measured against the snapshot's own `snapshot_at` timestamp.

## Why this exists

Public records about a domain are easy to collect and easy to over-read. A similar name is not proof of impersonation. A certificate log entry is not proof that a host is live. A missing DMARC record is not proof that spoofed mail is being delivered.

This project keeps that distinction in the output. Each finding has:

- a severity
- supporting evidence and the snapshot section it came from
- a confidence level
- a short note on what the evidence does not prove

The first version is intentionally small: standard library only, one snapshot format, and a fixed set of rules that can be explained in an interview.

## Requirements

- Go 1.22 or later
- No third-party modules
- No network access at runtime

## Setup

### Linux and macOS

```bash
git clone https://github.com/dkupratis-debug/domain-exposure-review.git
cd domain-exposure-review
go test ./...
go build -o domain-exposure-review ./cmd/domain-exposure-review
```

### Windows PowerShell

```powershell
git clone https://github.com/dkupratis-debug/domain-exposure-review.git
cd domain-exposure-review
go test ./...
go build -o domain-exposure-review.exe ./cmd/domain-exposure-review
```

## Demo

One command, from the repository root:

```bash
go run ./cmd/domain-exposure-review -snapshot samples/exposed.northwind.example.json
```

PowerShell uses the same `go run` command. `go run` reports a non-zero program exit as exit status 1. To observe this tool's documented exit codes, run the built binary.

```bash
./domain-exposure-review -snapshot samples/clean.northwind.example.json
echo $?

./domain-exposure-review -snapshot samples/exposed.northwind.example.json
echo $?
```

```powershell
.\domain-exposure-review.exe -snapshot samples\clean.northwind.example.json
$LASTEXITCODE

.\domain-exposure-review.exe -snapshot samples\exposed.northwind.example.json
$LASTEXITCODE
```

Other formats:

```bash
./domain-exposure-review -snapshot samples/exposed.northwind.example.json -format json
./domain-exposure-review -snapshot samples/exposed.northwind.example.json -format markdown
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The snapshot was valid and produced no findings |
| 1 | Usage error or invalid snapshot |
| 2 | The snapshot was valid and produced one or more findings |

## Sample snapshots

All samples are fictional. Names use reserved suffixes such as `.example` and `.test`. Addresses use documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and `2001:db8::/32`.

| File | Purpose |
| --- | --- |
| `samples/clean.northwind.example.json` | Northwind Traders with inventory, mail, and CAA in expected shape |
| `samples/exposed.northwind.example.json` | Same organization with lookalikes, leftover names, a dangling CNAME, and weak mail settings |
| `samples/mail.harbor.test.json` | Harbor Analytics with permissive SPF, missing DMARC, and an added-word lookalike |

## Sample output

Clean snapshot, exit code 0:

```
domain-exposure-review
snapshot_at: 2026-06-15T12:00:00Z
organization: Northwind Traders (northwind.example)
findings: 0

No findings.
```

Exposed snapshot, exit code 2:

```
domain-exposure-review
snapshot_at: 2026-06-15T12:00:00Z
organization: Northwind Traders (northwind.example)
findings: 9

[HIGH] dangling-cname  assets.northwind.example
  title: Dangling CNAME candidate
  confidence: medium
  evidence:
    - dns: assets.northwind.example CNAME assets.legacy-cdn.test
    - dns: assets.legacy-cdn.test has no A, AAAA, or CNAME records in the snapshot
  does not prove: Missing records in this snapshot do not prove the target is unregistered or available for takeover.

[HIGH] lookalike  northw1nd.example
  title: Lookalike domain
  confidence: high
  evidence:
    - lookalike_candidates: northw1nd.example compared with owned domain northwind.example
    - lookalike_candidates: typo: brand label "northw1nd" is edit distance 1 from "northwind"
    - lookalike_candidates: registered_at 2026-06-01T00:00:00Z is 14 days before snapshot_at 2026-06-15T12:00:00Z (recent threshold 90 days)
    - lookalike_candidates: MX records present: mail.northw1nd.example
    - lookalike_candidates: A records present: 198.51.100.20
  does not prove: Name similarity does not prove impersonation, phishing, or that the domain is operated by an attacker.

[HIGH] lookalike  northwind-login.test
  title: Lookalike domain
  confidence: medium
  evidence:
    - lookalike_candidates: northwind-login.test compared with owned domain northwind.example
    - lookalike_candidates: added words: brand label "northwind-login" contains owned label "northwind" plus extra text
    - lookalike_candidates: registered_at 2026-05-20T00:00:00Z is 26 days before snapshot_at 2026-06-15T12:00:00Z (recent threshold 90 days)
    - lookalike_candidates: MX records present: inbox.northwind-login.test
    - lookalike_candidates: A records present: 203.0.113.15
  does not prove: Name similarity does not prove impersonation, phishing, or that the domain is operated by an attacker.

[HIGH] unexpected-subdomain  old-vpn.northwind.example
  title: Unexpected subdomain in certificate logs
  confidence: medium
  evidence:
    - certificate_transparency: old-vpn.northwind.example appeared on a certificate logged at 2026-05-01T08:00:00Z by Example CA (45 days before snapshot_at)
    - inventory: old-vpn.northwind.example is absent from inventory.hosts
    - dns: old-vpn.northwind.example still has records in the snapshot DNS section
  does not prove: A logged certificate does not prove the hostname currently resolves, is reachable, or is unauthorized.

[MEDIUM] email-dmarc  northwind.example
  title: DMARC policy is none
  confidence: high
  evidence:
    - dns: _dmarc.northwind.example publishes p=none, which requests monitoring without quarantine or reject
  does not prove: p=none does not prove that receivers deliver unauthenticated mail.

[MEDIUM] lookalike  northwnid.example
  title: Lookalike domain
  confidence: high
  evidence:
    - lookalike_candidates: northwnid.example compared with owned domain northwind.example
    - lookalike_candidates: character swap: brand label "northwnid" is an adjacent transposition of "northwind"
    - lookalike_candidates: registered_at 2020-02-14T00:00:00Z is 2313 days before snapshot_at 2026-06-15T12:00:00Z (recent threshold 90 days)
    - lookalike_candidates: no MX records in the snapshot
    - lookalike_candidates: A records present: 198.51.100.21
  does not prove: Name similarity does not prove impersonation, phishing, or that the domain is operated by an attacker.

[MEDIUM] unexpected-subdomain  staging.northwind.example
  title: Unexpected subdomain in certificate logs
  confidence: medium
  evidence:
    - certificate_transparency: staging.northwind.example appeared on a certificate logged at 2025-11-02T16:45:00Z by Example CA (224 days before snapshot_at)
    - inventory: staging.northwind.example is absent from inventory.hosts
    - dns: staging.northwind.example has no records in the snapshot DNS section
  does not prove: A logged certificate does not prove the hostname currently resolves, is reachable, or is unauthorized.

[LOW] caa-missing  northwind.example
  title: Missing CAA record
  confidence: high
  evidence:
    - dns: northwind.example has no CAA records in the snapshot
  does not prove: Missing CAA does not prove that an unauthorized certificate has been or will be issued.

[LOW] email-spf  northwind.example
  title: SPF softfail policy
  confidence: high
  evidence:
    - dns: northwind.example SPF uses ~all rather than -all
  does not prove: Softfail is weaker than fail, but it does not prove that unauthorized mail is accepted.
```

Findings are sorted by severity, then kind, then subject. The same snapshot always produces the same report.

## Rules

The review compares names after lowercasing and stripping a trailing dot.

### Lookalike domains

Each `lookalike_candidates` entry is compared with every owned domain. Candidates that are owned domains, or subdomains of owned domains, are skipped.

A candidate matches when its brand label is:

- a typo: Levenshtein distance 1 or 2 from an owned brand label
- a character swap: one adjacent transposition of an owned brand label
- an added-word form: the owned brand label plus extra text, including hyphenated forms such as `northwind-login`
- the same brand label on a different suffix

The brand label is the label immediately left of the final suffix. That is enough for the reserved names used here, such as `northwind.example`.

Severity starts at medium. It becomes high when the candidate was registered within 90 days of `snapshot_at`, or when the snapshot lists MX records for it. Confidence is high for a distance-1 typo, a character swap, or a same-label match. Other matches are medium confidence.

### Unexpected subdomains

A certificate transparency name is reported when it is a subdomain of an owned domain and is absent from `inventory.hosts`. Wildcard names are ignored. Severity is high when the same name still has DNS records in the snapshot, otherwise medium. Confidence is medium.

### Dangling CNAME candidates

A DNS name with a CNAME is reported when following CNAME records inside the snapshot never reaches an A or AAAA record. The walk stops at a missing target or a cycle. Severity is high. Confidence is medium.

### SPF, DMARC, and CAA

These checks run for every owned domain.

| Condition | Severity |
| --- | --- |
| No SPF record, more than one SPF record, `+all`, or bare `all` | high |
| SPF `?all`, or SPF with no `all` mechanism | medium |
| SPF `~all` | low |
| SPF `-all` | no finding |
| No DMARC record, more than one DMARC record, or no `p=` tag | high |
| DMARC `p=none` | medium |
| DMARC `p=quarantine` or `p=reject` | no finding |
| No CAA records | low |

## Input format

The snapshot is one JSON object. Unknown fields are rejected. Timestamps must be RFC3339.

```json
{
  "snapshot_at": "2026-06-15T12:00:00Z",
  "organization": {
    "name": "Northwind Traders",
    "primary_domain": "northwind.example"
  },
  "owned_domains": ["northwind.example"],
  "dns": {
    "northwind.example": {
      "a": ["192.0.2.10"],
      "mx": [{"priority": 10, "host": "mail.northwind.example"}],
      "txt": ["v=spf1 mx -all"],
      "caa": [{"flags": 0, "tag": "issue", "value": "ca.example"}]
    },
    "_dmarc.northwind.example": {
      "txt": ["v=DMARC1; p=reject"]
    }
  },
  "registration": {
    "northwind.example": {
      "created_at": "2014-03-01T00:00:00Z",
      "registrar": "Example Registrar"
    }
  },
  "certificate_transparency": [
    {
      "logged_at": "2026-05-01T08:00:00Z",
      "issuer": "Example CA",
      "names": ["northwind.example", "www.northwind.example"]
    }
  ],
  "inventory": {
    "hosts": [
      {"name": "northwind.example", "role": "apex"}
    ]
  },
  "lookalike_candidates": [
    {
      "domain": "northw1nd.example",
      "registered_at": "2026-06-01T00:00:00Z",
      "mx": ["mail.northw1nd.example"],
      "a": ["198.51.100.20"]
    }
  ]
}
```

`organization.primary_domain` must appear in `owned_domains`. DNS keys, inventory names, and candidate domains must be hostnames with at least two labels. `_dmarc` is allowed as a first label. A CNAME cannot share a name with other record types.

### Size limits

| Limit | Value |
| --- | --- |
| Snapshot file | 1 MiB |
| Owned domains | 32 |
| DNS names | 256 |
| Records of one type on one name | 32 |
| TXT string | 1024 characters |
| Certificate transparency entries | 512 |
| Names on one certificate | 64 |
| Inventory hosts | 256 |
| Lookalike candidates | 128 |

Invalid input produces a single error on stderr and exit code 1.

## Limitations

- The tool reviews only what is in the snapshot. It does not collect live DNS, WHOIS, or certificate data.
- Brand-label comparison treats the final label as the suffix. Multi-label public suffixes are outside this version's scope.
- Lookalike matching uses the supplied candidate list. It does not generate every possible typo.
- Wildcard certificate names are not expanded into hostnames.
- A dangling CNAME finding means the snapshot lacks address records for the target. The snapshot may simply be incomplete.
- SPF and DMARC checks read published policy strings. They do not evaluate a message or a receiver's local policy.
- Registration records for owned domains are loaded and validated, but this version does not score expiry or registrar changes.
- Sample output describes fictional records only.

## Layout

```
cmd/domain-exposure-review/   CLI entry point and exit codes
internal/review/              snapshot loading, rules, and report formatting
samples/                      fictional snapshots
```

## License

MIT. See [LICENSE](LICENSE).
