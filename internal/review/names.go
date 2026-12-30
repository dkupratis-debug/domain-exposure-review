package review

import (
	"fmt"
	"net"
	"strings"
	"unicode"
)

// NormalizeName lowercases a hostname, strips a trailing dot, and checks label syntax.
// Underscores are allowed only as the first character of a label so names such as
// _dmarc.northwind.example remain valid.
func NormalizeName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	name = strings.TrimSuffix(name, ".")
	name = strings.ToLower(name)
	if name == "" {
		return "", fmt.Errorf("hostname is empty")
	}
	if len(name) > MaxStringLength {
		return "", fmt.Errorf("hostname exceeds %d characters", MaxStringLength)
	}
	if strings.Contains(name, "..") {
		return "", fmt.Errorf("hostname %q has an empty label", raw)
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("hostname %q must contain at least two labels", raw)
	}
	for _, label := range labels {
		if err := validateLabel(label); err != nil {
			return "", fmt.Errorf("hostname %q: %w", raw, err)
		}
	}
	return name, nil
}

func validateLabel(label string) error {
	if label == "" {
		return fmt.Errorf("empty label")
	}
	if len(label) > 63 {
		return fmt.Errorf("label %q exceeds 63 characters", label)
	}
	for i, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			continue
		case r == '-' && i > 0 && i < len(label)-1:
			continue
		case r == '_' && i == 0:
			continue
		default:
			return fmt.Errorf("label %q contains invalid character %q", label, r)
		}
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("label %q starts or ends with a hyphen", label)
	}
	return nil
}

// BrandLabel returns the left-most label of a two-or-more-label name.
// Samples use reserved suffixes such as .example and .test, so the public
// suffix is treated as the final label. That limitation is documented.
func BrandLabel(name string) string {
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return name
	}
	return labels[len(labels)-2]
}

// IsOwned reports whether name is an owned domain or a subdomain of one.
func IsOwned(name string, owned map[string]struct{}) bool {
	if _, ok := owned[name]; ok {
		return true
	}
	for domain := range owned {
		if strings.HasSuffix(name, "."+domain) {
			return true
		}
	}
	return false
}

// IsSubdomainOf reports whether name is a strict subdomain of parent.
func IsSubdomainOf(name, parent string) bool {
	return strings.HasSuffix(name, "."+parent)
}

func validateIP(raw, family string) error {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return fmt.Errorf("invalid IP address %q", raw)
	}
	switch family {
	case "a":
		if ip.To4() == nil {
			return fmt.Errorf("%q is not an IPv4 address", raw)
		}
	case "aaaa":
		if ip.To4() != nil || ip.To16() == nil {
			return fmt.Errorf("%q is not an IPv6 address", raw)
		}
	}
	return nil
}

func validateBoundedString(field, value string, max int, required bool) error {
	if required && strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(value) > max {
		return fmt.Errorf("%s exceeds %d characters", field, max)
	}
	for _, r := range value {
		if r == 0 || (unicode.IsControl(r) && r != '\t') {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}
