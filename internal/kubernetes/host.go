package kubernetes

import (
	"fmt"
	"net/url"
	"strings"
)

var allowedHosts []string

// SetAllowedHosts configures the hosts that Kubernetes providers may contact.
func SetAllowedHosts(hosts []string) {
	allowedHosts = make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host != "" {
			allowedHosts = append(allowedHosts, host)
		}
	}
}

// AllowedHosts returns the configured Kubernetes provider hosts.
func AllowedHosts() []string {
	return append([]string(nil), allowedHosts...)
}

// ValidateHost verifies that a provider host is an allowed HTTPS endpoint.
func ValidateHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("provider host cannot be empty")
	}

	hostURL := host
	if !strings.Contains(host, "://") {
		hostURL = "https://" + host
	}

	u, err := url.Parse(hostURL)
	if err != nil {
		return fmt.Errorf("invalid provider host: %v", err)
	}

	if u.Scheme != "https" {
		return fmt.Errorf("provider host must use https")
	}

	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(hostURL, "#") {
		return fmt.Errorf("provider host must not contain userinfo, query or fragment")
	}

	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("provider host must not contain a path")
	}

	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return fmt.Errorf("provider host cannot be empty")
	}

	if len(allowedHosts) == 0 {
		return fmt.Errorf("no allowed provider hosts configured (set KUBERNETES_PROVIDER_ALLOWED_HOSTS)")
	}

	for _, allowedHost := range allowedHosts {
		if strings.HasPrefix(allowedHost, "*.") {
			suffix := allowedHost[1:]
			prefix := strings.TrimSuffix(hostname, suffix)
			if strings.HasSuffix(hostname, suffix) && prefix != "" && prefix != "." {
				return nil
			}
			continue
		}

		if hostname == allowedHost {
			return nil
		}
	}

	return fmt.Errorf("provider host %q is not in the allowed hosts list", host)
}

// ValidateHost verifies that this provider's host is an allowed HTTPS endpoint.
func (p *Provider) ValidateHost() error {
	return ValidateHost(p.Host)
}
