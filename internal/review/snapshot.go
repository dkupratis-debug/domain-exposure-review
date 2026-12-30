package review

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// Load reads a snapshot from path, enforces the size limit, and validates it.
func Load(path string) (*Model, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open snapshot: %w", err)
	}
	defer f.Close()

	limited := io.LimitReader(f, int64(MaxSnapshotBytes)+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read snapshot: %w", err)
	}
	if len(data) > MaxSnapshotBytes {
		return nil, fmt.Errorf("snapshot exceeds %d byte limit", MaxSnapshotBytes)
	}
	return Parse(data)
}

// Parse decodes and validates snapshot JSON already held in memory.
func Parse(data []byte) (*Model, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("snapshot is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var snap Snapshot
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("invalid JSON: trailing data after snapshot object")
		}
		return nil, fmt.Errorf("invalid JSON: trailing data after snapshot object")
	}
	return validate(snap)
}

func validate(snap Snapshot) (*Model, error) {
	snapshotAt, err := parseRequiredTime("snapshot_at", snap.SnapshotAt)
	if err != nil {
		return nil, err
	}
	if err := validateBoundedString("organization.name", snap.Organization.Name, MaxOrgNameLength, true); err != nil {
		return nil, err
	}
	primary, err := NormalizeName(snap.Organization.PrimaryDomain)
	if err != nil {
		return nil, fmt.Errorf("organization.primary_domain: %w", err)
	}
	if len(snap.OwnedDomains) == 0 {
		return nil, fmt.Errorf("owned_domains must contain at least one domain")
	}
	if len(snap.OwnedDomains) > MaxOwnedDomains {
		return nil, fmt.Errorf("owned_domains exceeds %d entries", MaxOwnedDomains)
	}

	owned := make(map[string]struct{}, len(snap.OwnedDomains))
	ownedList := make([]string, 0, len(snap.OwnedDomains))
	for i, raw := range snap.OwnedDomains {
		name, err := NormalizeName(raw)
		if err != nil {
			return nil, fmt.Errorf("owned_domains[%d]: %w", i, err)
		}
		if _, exists := owned[name]; exists {
			return nil, fmt.Errorf("owned_domains[%d]: duplicate domain %q", i, name)
		}
		owned[name] = struct{}{}
		ownedList = append(ownedList, name)
	}
	if _, ok := owned[primary]; !ok {
		return nil, fmt.Errorf("owned_domains must include organization.primary_domain %q", primary)
	}
	sort.Strings(ownedList)

	dns, err := validateDNS(snap.DNS)
	if err != nil {
		return nil, err
	}
	registration, err := validateRegistration(snap.Registration, snapshotAt)
	if err != nil {
		return nil, err
	}
	ct, err := validateCT(snap.CertificateTransparency, snapshotAt)
	if err != nil {
		return nil, err
	}
	inventory, err := validateInventory(snap.Inventory)
	if err != nil {
		return nil, err
	}
	candidates, err := validateCandidates(snap.LookalikeCandidates, snapshotAt)
	if err != nil {
		return nil, err
	}

	return &Model{
		SnapshotAt:    snapshotAt,
		OrgName:       strings.TrimSpace(snap.Organization.Name),
		PrimaryDomain: primary,
		Owned:         owned,
		OwnedList:     ownedList,
		DNS:           dns,
		Registration:  registration,
		CT:            ct,
		Inventory:     inventory,
		Candidates:    candidates,
	}, nil
}

func validateDNS(in map[string]DNSRecords) (map[string]DNSRecords, error) {
	if in == nil {
		return nil, fmt.Errorf("dns is required")
	}
	if len(in) > MaxDNSNames {
		return nil, fmt.Errorf("dns exceeds %d names", MaxDNSNames)
	}
	out := make(map[string]DNSRecords, len(in))
	for raw, rec := range in {
		name, err := NormalizeName(raw)
		if err != nil {
			return nil, fmt.Errorf("dns[%q]: %w", raw, err)
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("dns[%q]: duplicate name after normalization", raw)
		}
		normalized, err := validateRecords(name, rec)
		if err != nil {
			return nil, err
		}
		out[name] = normalized
	}
	return out, nil
}

func validateRecords(name string, rec DNSRecords) (DNSRecords, error) {
	prefix := fmt.Sprintf("dns[%q]", name)
	if err := checkCount(prefix+".a", len(rec.A)); err != nil {
		return DNSRecords{}, err
	}
	if err := checkCount(prefix+".aaaa", len(rec.AAAA)); err != nil {
		return DNSRecords{}, err
	}
	if err := checkCount(prefix+".cname", len(rec.CNAME)); err != nil {
		return DNSRecords{}, err
	}
	if err := checkCount(prefix+".mx", len(rec.MX)); err != nil {
		return DNSRecords{}, err
	}
	if err := checkCount(prefix+".txt", len(rec.TXT)); err != nil {
		return DNSRecords{}, err
	}
	if err := checkCount(prefix+".ns", len(rec.NS)); err != nil {
		return DNSRecords{}, err
	}
	if err := checkCount(prefix+".caa", len(rec.CAA)); err != nil {
		return DNSRecords{}, err
	}

	out := DNSRecords{}
	for i, ip := range rec.A {
		if err := validateIP(ip, "a"); err != nil {
			return DNSRecords{}, fmt.Errorf("%s.a[%d]: %w", prefix, i, err)
		}
		out.A = append(out.A, strings.TrimSpace(ip))
	}
	for i, ip := range rec.AAAA {
		if err := validateIP(ip, "aaaa"); err != nil {
			return DNSRecords{}, fmt.Errorf("%s.aaaa[%d]: %w", prefix, i, err)
		}
		out.AAAA = append(out.AAAA, strings.TrimSpace(ip))
	}
	for i, target := range rec.CNAME {
		n, err := NormalizeName(target)
		if err != nil {
			return DNSRecords{}, fmt.Errorf("%s.cname[%d]: %w", prefix, i, err)
		}
		out.CNAME = append(out.CNAME, n)
	}
	for i, mx := range rec.MX {
		if mx.Priority < 0 || mx.Priority > 65535 {
			return DNSRecords{}, fmt.Errorf("%s.mx[%d]: priority must be between 0 and 65535", prefix, i)
		}
		host, err := NormalizeName(mx.Host)
		if err != nil {
			return DNSRecords{}, fmt.Errorf("%s.mx[%d].host: %w", prefix, i, err)
		}
		out.MX = append(out.MX, MXRecord{Priority: mx.Priority, Host: host})
	}
	for i, txt := range rec.TXT {
		if err := validateBoundedString(fmt.Sprintf("%s.txt[%d]", prefix, i), txt, MaxTXTLength, true); err != nil {
			return DNSRecords{}, err
		}
		out.TXT = append(out.TXT, txt)
	}
	for i, ns := range rec.NS {
		n, err := NormalizeName(ns)
		if err != nil {
			return DNSRecords{}, fmt.Errorf("%s.ns[%d]: %w", prefix, i, err)
		}
		out.NS = append(out.NS, n)
	}
	for i, caa := range rec.CAA {
		if caa.Flags < 0 || caa.Flags > 255 {
			return DNSRecords{}, fmt.Errorf("%s.caa[%d]: flags must be between 0 and 255", prefix, i)
		}
		if err := validateBoundedString(fmt.Sprintf("%s.caa[%d].tag", prefix, i), caa.Tag, 32, true); err != nil {
			return DNSRecords{}, err
		}
		if err := validateBoundedString(fmt.Sprintf("%s.caa[%d].value", prefix, i), caa.Value, MaxStringLength, true); err != nil {
			return DNSRecords{}, err
		}
		out.CAA = append(out.CAA, CAARecord{
			Flags: caa.Flags,
			Tag:   strings.ToLower(strings.TrimSpace(caa.Tag)),
			Value: strings.TrimSpace(caa.Value),
		})
	}
	if len(out.CNAME) > 0 && (len(out.A) > 0 || len(out.AAAA) > 0 || len(out.MX) > 0 || len(out.TXT) > 0 || len(out.NS) > 0 || len(out.CAA) > 0) {
		return DNSRecords{}, fmt.Errorf("%s: CNAME cannot be combined with other record types", prefix)
	}
	if len(out.CNAME) > 1 {
		return DNSRecords{}, fmt.Errorf("%s: at most one CNAME is allowed", prefix)
	}
	return out, nil
}

func validateRegistration(in map[string]Registration, snapshotAt time.Time) (map[string]parsedRegistration, error) {
	if in == nil {
		return map[string]parsedRegistration{}, nil
	}
	if len(in) > MaxOwnedDomains+MaxLookalikeCandidates {
		return nil, fmt.Errorf("registration exceeds %d entries", MaxOwnedDomains+MaxLookalikeCandidates)
	}
	out := make(map[string]parsedRegistration, len(in))
	for raw, reg := range in {
		name, err := NormalizeName(raw)
		if err != nil {
			return nil, fmt.Errorf("registration[%q]: %w", raw, err)
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("registration[%q]: duplicate name after normalization", raw)
		}
		created, err := parseRequiredTime(fmt.Sprintf("registration[%q].created_at", name), reg.CreatedAt)
		if err != nil {
			return nil, err
		}
		if created.After(snapshotAt) {
			return nil, fmt.Errorf("registration[%q].created_at is after snapshot_at", name)
		}
		parsed := parsedRegistration{CreatedAt: created, Registrar: strings.TrimSpace(reg.Registrar)}
		if err := validateBoundedString(fmt.Sprintf("registration[%q].registrar", name), reg.Registrar, MaxRegistrarLength, false); err != nil {
			return nil, err
		}
		if strings.TrimSpace(reg.ExpiresAt) != "" {
			expires, err := parseRequiredTime(fmt.Sprintf("registration[%q].expires_at", name), reg.ExpiresAt)
			if err != nil {
				return nil, err
			}
			parsed.ExpiresAt = expires
			parsed.HasExpiry = true
		}
		out[name] = parsed
	}
	return out, nil
}

func validateCT(in []CTEntry, snapshotAt time.Time) ([]parsedCT, error) {
	if len(in) > MaxCTEntries {
		return nil, fmt.Errorf("certificate_transparency exceeds %d entries", MaxCTEntries)
	}
	out := make([]parsedCT, 0, len(in))
	for i, entry := range in {
		logged, err := parseRequiredTime(fmt.Sprintf("certificate_transparency[%d].logged_at", i), entry.LoggedAt)
		if err != nil {
			return nil, err
		}
		if logged.After(snapshotAt) {
			return nil, fmt.Errorf("certificate_transparency[%d].logged_at is after snapshot_at", i)
		}
		if err := validateBoundedString(fmt.Sprintf("certificate_transparency[%d].issuer", i), entry.Issuer, MaxIssuerLength, true); err != nil {
			return nil, err
		}
		if len(entry.Names) == 0 {
			return nil, fmt.Errorf("certificate_transparency[%d].names must not be empty", i)
		}
		if len(entry.Names) > MaxNamesPerCert {
			return nil, fmt.Errorf("certificate_transparency[%d].names exceeds %d entries", i, MaxNamesPerCert)
		}
		names := make([]string, 0, len(entry.Names))
		seen := map[string]struct{}{}
		for j, raw := range entry.Names {
			name, err := normalizeCTName(raw)
			if err != nil {
				return nil, fmt.Errorf("certificate_transparency[%d].names[%d]: %w", i, j, err)
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
		}
		sort.Strings(names)
		out = append(out, parsedCT{LoggedAt: logged, Issuer: strings.TrimSpace(entry.Issuer), Names: names})
	}
	return out, nil
}

func normalizeCTName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if strings.HasPrefix(name, "*.") {
		rest, err := NormalizeName(strings.TrimPrefix(name, "*."))
		if err != nil {
			return "", err
		}
		return "*." + rest, nil
	}
	return NormalizeName(name)
}

func validateInventory(inv Inventory) (map[string]InventoryHost, error) {
	if len(inv.Hosts) > MaxInventoryHosts {
		return nil, fmt.Errorf("inventory.hosts exceeds %d entries", MaxInventoryHosts)
	}
	out := make(map[string]InventoryHost, len(inv.Hosts))
	for i, host := range inv.Hosts {
		name, err := NormalizeName(host.Name)
		if err != nil {
			return nil, fmt.Errorf("inventory.hosts[%d].name: %w", i, err)
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("inventory.hosts[%d]: duplicate host %q", i, name)
		}
		if err := validateBoundedString(fmt.Sprintf("inventory.hosts[%d].role", i), host.Role, MaxRoleLength, false); err != nil {
			return nil, err
		}
		out[name] = InventoryHost{Name: name, Role: strings.TrimSpace(host.Role)}
	}
	return out, nil
}

func validateCandidates(in []LookalikeCandidate, snapshotAt time.Time) ([]parsedCandidate, error) {
	if len(in) > MaxLookalikeCandidates {
		return nil, fmt.Errorf("lookalike_candidates exceeds %d entries", MaxLookalikeCandidates)
	}
	out := make([]parsedCandidate, 0, len(in))
	seen := map[string]struct{}{}
	for i, cand := range in {
		name, err := NormalizeName(cand.Domain)
		if err != nil {
			return nil, fmt.Errorf("lookalike_candidates[%d].domain: %w", i, err)
		}
		if _, exists := seen[name]; exists {
			return nil, fmt.Errorf("lookalike_candidates[%d]: duplicate domain %q", i, name)
		}
		seen[name] = struct{}{}
		parsed := parsedCandidate{Domain: name}
		if strings.TrimSpace(cand.RegisteredAt) != "" {
			registered, err := parseRequiredTime(fmt.Sprintf("lookalike_candidates[%d].registered_at", i), cand.RegisteredAt)
			if err != nil {
				return nil, err
			}
			if registered.After(snapshotAt) {
				return nil, fmt.Errorf("lookalike_candidates[%d].registered_at is after snapshot_at", i)
			}
			parsed.RegisteredAt = registered
			parsed.HasReg = true
		}
		if err := checkCount(fmt.Sprintf("lookalike_candidates[%d].mx", i), len(cand.MX)); err != nil {
			return nil, err
		}
		if err := checkCount(fmt.Sprintf("lookalike_candidates[%d].a", i), len(cand.A)); err != nil {
			return nil, err
		}
		for j, mx := range cand.MX {
			host, err := NormalizeName(mx)
			if err != nil {
				return nil, fmt.Errorf("lookalike_candidates[%d].mx[%d]: %w", i, j, err)
			}
			parsed.MX = append(parsed.MX, host)
		}
		for j, ip := range cand.A {
			if err := validateIP(ip, "a"); err != nil {
				return nil, fmt.Errorf("lookalike_candidates[%d].a[%d]: %w", i, j, err)
			}
			parsed.A = append(parsed.A, strings.TrimSpace(ip))
		}
		sort.Strings(parsed.MX)
		sort.Strings(parsed.A)
		out = append(out, parsed)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out, nil
}

func checkCount(field string, n int) error {
	if n > MaxRecordsPerType {
		return fmt.Errorf("%s exceeds %d records", field, MaxRecordsPerType)
	}
	return nil
}

func parseRequiredTime(field, value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, fmt.Errorf("%s is required", field)
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be RFC3339: %w", field, err)
	}
	return t.UTC(), nil
}
