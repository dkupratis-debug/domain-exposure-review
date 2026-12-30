package review

import (
	"fmt"
	"strings"
)

func emailFindings(model *Model) []Finding {
	var findings []Finding
	for _, domain := range model.OwnedList {
		findings = append(findings, spfFinding(model, domain)...)
		findings = append(findings, dmarcFinding(model, domain)...)
		findings = append(findings, caaFinding(model, domain)...)
	}
	return findings
}

func spfFinding(model *Model, domain string) []Finding {
	records := spfRecords(model.DNS[domain].TXT)
	switch {
	case len(records) == 0:
		return []Finding{emailResult(
			"email-spf/"+domain,
			"email-spf",
			"Missing SPF record",
			domain,
			SeverityHigh,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: domain + " has no TXT record whose version token is v=spf1"}},
			"A missing SPF record in this snapshot does not prove mail from the domain is currently accepted or forged.",
		)}
	case len(records) > 1:
		return []Finding{emailResult(
			"email-spf/"+domain,
			"email-spf",
			"Multiple SPF records",
			domain,
			SeverityHigh,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: fmt.Sprintf("%s has %d TXT records whose version token is v=spf1", domain, len(records))}},
			"Multiple SPF records are invalid, but this snapshot does not show how receiving servers treat the domain's mail.",
		)}
	}

	policy, qualifier := spfAllPolicy(records[0])
	switch policy {
	case "pass":
		return []Finding{emailResult(
			"email-spf/"+domain,
			"email-spf",
			"Permissive SPF policy",
			domain,
			SeverityHigh,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: fmt.Sprintf("%s SPF ends with %sall, which authorizes any sender", domain, qualifier)}},
			"A permissive SPF policy does not prove that spoofed mail is being sent or delivered.",
		)}
	case "neutral":
		return []Finding{emailResult(
			"email-spf/"+domain,
			"email-spf",
			"Neutral SPF policy",
			domain,
			SeverityMedium,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: fmt.Sprintf("%s SPF uses ?all, which neither passes nor fails unauthorized senders", domain)}},
			"A neutral SPF result does not prove that receiving servers ignore authentication failures.",
		)}
	case "softfail":
		return []Finding{emailResult(
			"email-spf/"+domain,
			"email-spf",
			"SPF softfail policy",
			domain,
			SeverityLow,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: fmt.Sprintf("%s SPF uses ~all rather than -all", domain)}},
			"Softfail is weaker than fail, but it does not prove that unauthorized mail is accepted.",
		)}
	case "missing":
		return []Finding{emailResult(
			"email-spf/"+domain,
			"email-spf",
			"SPF record has no all mechanism",
			domain,
			SeverityMedium,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: domain + " SPF record has no all mechanism, so the default result is neutral"}},
			"The missing all mechanism does not prove how a particular receiver scores the domain.",
		)}
	default:
		return nil
	}
}

func dmarcFinding(model *Model, domain string) []Finding {
	name := "_dmarc." + domain
	records := dmarcRecords(model.DNS[name].TXT)
	if len(records) == 0 {
		return []Finding{emailResult(
			"email-dmarc/"+domain,
			"email-dmarc",
			"Missing DMARC record",
			domain,
			SeverityHigh,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: name + " has no TXT record whose version token is v=DMARC1"}},
			"A missing DMARC record does not prove that spoofed mail is being delivered.",
		)}
	}
	if len(records) > 1 {
		return []Finding{emailResult(
			"email-dmarc/"+domain,
			"email-dmarc",
			"Multiple DMARC records",
			domain,
			SeverityHigh,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: fmt.Sprintf("%s has %d TXT records whose version token is v=DMARC1", name, len(records))}},
			"Multiple DMARC records are invalid, but this snapshot does not show receiver behavior.",
		)}
	}

	policy := dmarcPolicy(records[0])
	switch policy {
	case "":
		return []Finding{emailResult(
			"email-dmarc/"+domain,
			"email-dmarc",
			"DMARC record has no policy",
			domain,
			SeverityHigh,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: name + " DMARC record has no p= tag"}},
			"A missing policy tag does not prove that receivers apply no filtering.",
		)}
	case "none":
		return []Finding{emailResult(
			"email-dmarc/"+domain,
			"email-dmarc",
			"DMARC policy is none",
			domain,
			SeverityMedium,
			ConfidenceHigh,
			[]Evidence{{Source: "dns", Detail: name + " publishes p=none, which requests monitoring without quarantine or reject"}},
			"p=none does not prove that receivers deliver unauthenticated mail.",
		)}
	case "quarantine", "reject":
		return nil
	default:
		return []Finding{emailResult(
			"email-dmarc/"+domain,
			"email-dmarc",
			"DMARC policy is unrecognized",
			domain,
			SeverityMedium,
			ConfidenceMedium,
			[]Evidence{{Source: "dns", Detail: fmt.Sprintf("%s publishes unrecognized p=%s", name, policy)}},
			"An unrecognized policy tag does not prove how receivers interpret the record.",
		)}
	}
}

func caaFinding(model *Model, domain string) []Finding {
	if len(model.DNS[domain].CAA) > 0 {
		return nil
	}
	return []Finding{emailResult(
		"caa-missing/"+domain,
		"caa-missing",
		"Missing CAA record",
		domain,
		SeverityLow,
		ConfidenceHigh,
		[]Evidence{{Source: "dns", Detail: domain + " has no CAA records in the snapshot"}},
		"Missing CAA does not prove that an unauthorized certificate has been or will be issued.",
	)}
}

func emailResult(id, kind, title, subject string, severity Severity, confidence Confidence, evidence []Evidence, limitation string) Finding {
	return Finding{
		ID:         id,
		Kind:       kind,
		Title:      title,
		Subject:    subject,
		Severity:   severity,
		Confidence: confidence,
		Evidence:   evidence,
		Limitation: limitation,
	}
}

func spfRecords(txt []string) []string {
	var out []string
	for _, rec := range txt {
		if hasVersionToken(rec, "v=spf1") {
			out = append(out, rec)
		}
	}
	return out
}

func dmarcRecords(txt []string) []string {
	var out []string
	for _, rec := range txt {
		if hasVersionToken(rec, "v=dmarc1") {
			out = append(out, rec)
		}
	}
	return out
}

// hasVersionToken reports whether record begins with an exact version token.
// A prefix such as v=spf10 or v=DMARC10 is not a match.
func hasVersionToken(record, version string) bool {
	rec := strings.ToLower(strings.TrimSpace(record))
	version = strings.ToLower(version)
	if rec == version {
		return true
	}
	if !strings.HasPrefix(rec, version) {
		return false
	}
	switch rec[len(version)] {
	case ' ', '\t', ';':
		return true
	default:
		return false
	}
}

func spfAllPolicy(record string) (policy, qualifier string) {
	fields := strings.Fields(record)
	for _, field := range fields {
		q := ""
		if len(field) > 0 {
			switch field[0] {
			case '+', '-', '~', '?':
				q = field[:1]
				field = field[1:]
			}
		}
		if strings.EqualFold(field, "all") {
			switch q {
			case "", "+":
				return "pass", q
			case "?":
				return "neutral", q
			case "~":
				return "softfail", q
			case "-":
				return "fail", q
			}
		}
	}
	return "missing", ""
}

func dmarcPolicy(record string) string {
	parts := strings.Split(record, ";")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(key), "p") {
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return ""
}
