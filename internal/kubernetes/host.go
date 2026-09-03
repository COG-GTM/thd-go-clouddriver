package kubernetes

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ValidateProviderHost verifies a provider's Host is an https URL whose
// hostname (and port, when the allowlist entry specifies one) matches an
// allowlist entry. Entries are exact hostnames (optionally `host:port`) or
// wildcard suffixes (`*.example.com`, matching one or more leading labels
// but not the bare suffix). Loopback, link-local, unspecified addresses and
// well-known metadata hostnames are always rejected.
func ValidateProviderHost(host string, allowedHosts []string) error {
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("provider host is required")
	}

	u, err := url.Parse(host)
	if err != nil {
		return err
	}

	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("provider host must use https")
	}

	if u.User != nil {
		return fmt.Errorf("provider host must not include userinfo")
	}

	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("provider host must not include a query or fragment")
	}

	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return fmt.Errorf("provider host must include a hostname")
	}

	ip := net.ParseIP(hostname)
	if hostname == "localhost" ||
		strings.HasSuffix(hostname, ".localhost") ||
		hostname == "metadata" ||
		hostname == "metadata.google.internal" ||
		(ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified())) {
		return fmt.Errorf("provider host is not allowed")
	}

	if len(allowedHosts) == 0 {
		return fmt.Errorf("no kubernetes provider hosts are allowed (set KUBERNETES_PROVIDER_ALLOWED_HOSTS)")
	}

	for _, allowedHost := range allowedHosts {
		allowedHost = strings.ToLower(strings.TrimSpace(allowedHost))
		if allowedHost == "" {
			continue
		}

		allowedHostname, allowedPort, hasPort := splitAllowedHost(allowedHost)
		if hasPort && allowedPort != u.Port() {
			continue
		}

		if strings.HasPrefix(allowedHostname, "*.") {
			if strings.HasSuffix(hostname, allowedHostname[1:]) && hostname != allowedHostname[2:] {
				return nil
			}
			continue
		}

		if hostname == allowedHostname {
			return nil
		}
	}

	return fmt.Errorf("provider host %q is not in the allowed hosts list", hostname)
}

func splitAllowedHost(allowedHost string) (string, string, bool) {
	if !strings.Contains(allowedHost, ":") {
		return allowedHost, "", false
	}

	hostname, port, err := net.SplitHostPort(allowedHost)
	if err == nil {
		return strings.Trim(hostname, "[]"), port, true
	}

	if strings.HasPrefix(allowedHost, "[") && strings.HasSuffix(allowedHost, "]") {
		return strings.Trim(allowedHost, "[]"), "", false
	}

	return allowedHost, "", false
}

// ParseAllowedHosts parses a comma-separated Kubernetes provider host allowlist.
func ParseAllowedHosts(s string) []string {
	hosts := strings.Split(s, ",")
	allowedHosts := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host != "" {
			allowedHosts = append(allowedHosts, host)
		}
	}

	return allowedHosts
}
