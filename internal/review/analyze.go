package review

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const toolName = "domain-exposure-review"

// Analyze applies the documented rules to a validated snapshot.
func Analyze(model *Model) Report {
	var findings []Finding
	findings = append(findings, lookalikeFindings(model)...)
	findings = append(findings, unexpectedSubdomainFindings(model)...)
	findings = append(findings, danglingCNAMEFindings(model)...)
	findings = append(findings, emailFindings(model)...)
	sortFindings(findings)
	if findings == nil {
		findings = []Finding{}
	}
	return Report{
		Tool:       toolName,
		SnapshotAt: model.SnapshotAt.Format(time.RFC3339),
		Organization: Organization{
			Name:          model.OrgName,
			PrimaryDomain: model.PrimaryDomain,
		},
		FindingCount: len(findings),
		Findings:     findings,
	}
}

func lookalikeFindings(model *Model) []Finding {
	var findings []Finding
	for _, cand := range model.Candidates {
		if IsOwned(cand.Domain, model.Owned) {
			continue
		}
		kind, matched := bestLookalikeMatch(cand.Domain, model.OwnedList)
		if kind == "" {
			continue
		}

		recent := false
		ageDays := 0
		if cand.HasReg {
			ageDays = daysBefore(model.SnapshotAt, cand.RegisteredAt)
			recent = ageDays <= RecentRegistrationDays
		}
		hasMail := len(cand.MX) > 0

		severity := SeverityMedium
		if recent || hasMail {
			severity = SeverityHigh
		}

		confidence := ConfidenceMedium
		switch kind {
		case lookalikeSwap:
			confidence = ConfidenceHigh
		case lookalikeTypo:
			if levenshtein(BrandLabel(cand.Domain), BrandLabel(matched)) == 1 {
				confidence = ConfidenceHigh
			}
		case lookalikeSameLabel:
			confidence = ConfidenceHigh
		}

		evidence := []Evidence{
			{Source: "lookalike_candidates", Detail: fmt.Sprintf("%s compared with owned domain %s", cand.Domain, matched)},
			{Source: "lookalike_candidates", Detail: lookalikeReason(kind, cand.Domain, matched)},
		}
		if cand.HasReg {
			evidence = append(evidence, Evidence{
				Source: "lookalike_candidates",
				Detail: fmt.Sprintf("registered_at %s is %d days before snapshot_at %s (recent threshold %d days)",
					cand.RegisteredAt.Format(time.RFC3339), ageDays, model.SnapshotAt.Format(time.RFC3339), RecentRegistrationDays),
			})
		} else {
			evidence = append(evidence, Evidence{
				Source: "lookalike_candidates",
				Detail: "registered_at is absent, so registration age was not used",
			})
		}
		if hasMail {
			evidence = append(evidence, Evidence{
				Source: "lookalike_candidates",
				Detail: "MX records present: " + strings.Join(cand.MX, ", "),
			})
		} else {
			evidence = append(evidence, Evidence{
				Source: "lookalike_candidates",
				Detail: "no MX records in the snapshot",
			})
		}
		if len(cand.A) > 0 {
			evidence = append(evidence, Evidence{
				Source: "lookalike_candidates",
				Detail: "A records present: " + strings.Join(cand.A, ", "),
			})
		}

		findings = append(findings, Finding{
			ID:         "lookalike/" + cand.Domain,
			Kind:       "lookalike",
			Title:      "Lookalike domain",
			Subject:    cand.Domain,
			Severity:   severity,
			Confidence: confidence,
			Evidence:   evidence,
			Limitation: "Name similarity does not prove impersonation, phishing, or that the domain is operated by an attacker.",
		})
	}
	return findings
}

func lookalikeReason(kind, candidate, owned string) string {
	switch kind {
	case lookalikeSwap:
		return fmt.Sprintf("character swap: brand label %q is an adjacent transposition of %q", BrandLabel(candidate), BrandLabel(owned))
	case lookalikeTypo:
		return fmt.Sprintf("typo: brand label %q is edit distance %d from %q", BrandLabel(candidate), levenshtein(BrandLabel(candidate), BrandLabel(owned)), BrandLabel(owned))
	case lookalikeAddedWords:
		return fmt.Sprintf("added words: brand label %q contains owned label %q plus extra text", BrandLabel(candidate), BrandLabel(owned))
	case lookalikeSameLabel:
		return fmt.Sprintf("same brand label %q on a different suffix than %s", BrandLabel(candidate), owned)
	default:
		return "lookalike match"
	}
}

func unexpectedSubdomainFindings(model *Model) []Finding {
	type observation struct {
		loggedAt time.Time
		issuer   string
	}
	seen := map[string]observation{}
	for _, entry := range model.CT {
		for _, name := range entry.Names {
			if strings.HasPrefix(name, "*.") {
				continue
			}
			if !isOwnedSubdomain(name, model.Owned) {
				continue
			}
			if _, known := model.Inventory[name]; known {
				continue
			}
			prev, ok := seen[name]
			if !ok || entry.LoggedAt.After(prev.loggedAt) {
				seen[name] = observation{loggedAt: entry.LoggedAt, issuer: entry.Issuer}
			}
		}
	}

	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)

	var findings []Finding
	for _, name := range names {
		obs := seen[name]
		ageDays := daysBefore(model.SnapshotAt, obs.loggedAt)
		_, hasDNS := model.DNS[name]
		severity := SeverityMedium
		if hasDNS {
			severity = SeverityHigh
		}
		evidence := []Evidence{
			{Source: "certificate_transparency", Detail: fmt.Sprintf("%s appeared on a certificate logged at %s by %s (%d days before snapshot_at)",
				name, obs.loggedAt.Format(time.RFC3339), obs.issuer, ageDays)},
			{Source: "inventory", Detail: name + " is absent from inventory.hosts"},
		}
		if hasDNS {
			evidence = append(evidence, Evidence{
				Source: "dns",
				Detail: name + " still has records in the snapshot DNS section",
			})
		} else {
			evidence = append(evidence, Evidence{
				Source: "dns",
				Detail: name + " has no records in the snapshot DNS section",
			})
		}
		findings = append(findings, Finding{
			ID:         "unexpected-subdomain/" + name,
			Kind:       "unexpected-subdomain",
			Title:      "Unexpected subdomain in certificate logs",
			Subject:    name,
			Severity:   severity,
			Confidence: ConfidenceMedium,
			Evidence:   evidence,
			Limitation: "A logged certificate does not prove the hostname currently resolves, is reachable, or is unauthorized.",
		})
	}
	return findings
}

func danglingCNAMEFindings(model *Model) []Finding {
	names := make([]string, 0, len(model.DNS))
	for name := range model.DNS {
		names = append(names, name)
	}
	sort.Strings(names)

	var findings []Finding
	for _, name := range names {
		rec := model.DNS[name]
		if len(rec.CNAME) != 1 {
			continue
		}
		target := rec.CNAME[0]
		if targetHasAddress(model, target) {
			continue
		}
		evidence := []Evidence{
			{Source: "dns", Detail: fmt.Sprintf("%s CNAME %s", name, target)},
			{Source: "dns", Detail: target + " has no A, AAAA, or CNAME records in the snapshot"},
		}
		if _, known := model.Inventory[name]; !known {
			evidence = append(evidence, Evidence{
				Source: "inventory",
				Detail: name + " is absent from inventory.hosts",
			})
		}
		findings = append(findings, Finding{
			ID:         "dangling-cname/" + name,
			Kind:       "dangling-cname",
			Title:      "Dangling CNAME candidate",
			Subject:    name,
			Severity:   SeverityHigh,
			Confidence: ConfidenceMedium,
			Evidence:   evidence,
			Limitation: "Missing records in this snapshot do not prove the target is unregistered or available for takeover.",
		})
	}
	return findings
}

func targetHasAddress(model *Model, target string) bool {
	seen := map[string]struct{}{}
	current := target
	for i := 0; i < 8; i++ {
		if _, loop := seen[current]; loop {
			return false
		}
		seen[current] = struct{}{}
		rec, ok := model.DNS[current]
		if !ok {
			return false
		}
		if len(rec.A) > 0 || len(rec.AAAA) > 0 {
			return true
		}
		if len(rec.CNAME) == 1 {
			current = rec.CNAME[0]
			continue
		}
		return false
	}
	return false
}

func isOwnedSubdomain(name string, owned map[string]struct{}) bool {
	for domain := range owned {
		if IsSubdomainOf(name, domain) {
			return true
		}
	}
	return false
}

func daysBefore(snapshotAt, event time.Time) int {
	if event.After(snapshotAt) {
		return 0
	}
	return int(snapshotAt.Sub(event).Hours() / 24)
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if severityRank(findings[i].Severity) != severityRank(findings[j].Severity) {
			return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
		}
		if findings[i].Kind != findings[j].Kind {
			return findings[i].Kind < findings[j].Kind
		}
		return findings[i].Subject < findings[j].Subject
	})
}

func severityRank(s Severity) int {
	switch s {
	case SeverityHigh:
		return 0
	case SeverityMedium:
		return 1
	case SeverityLow:
		return 2
	default:
		return 3
	}
}
