// Package hostguard binds outbound clients that carry stored credentials
// to an operator-configured set of destination hosts.
package hostguard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"golang.org/x/oauth2"
)

const maxRedirects = 10

var (
	cgnatNet  = mustCIDR("100.64.0.0/10")
	thisNet   = mustCIDR("0.0.0.0/8")
	nat64Net  = mustCIDR("64:ff9b::/96")
	awsIPv6MD = net.ParseIP("fd00:ec2::254")
	alibabaMD = net.ParseIP("100.100.100.200").To4()

	// Hostnames that always refer to the local machine or a cloud metadata service.
	blockedNames = []string{"localhost", "metadata", "metadata.google.internal"}
)

// NotAllowedError is returned when a destination is outside the allowlist.
type NotAllowedError struct {
	Destination string
	Reason      string
}

func (e *NotAllowedError) Error() string {
	return fmt.Sprintf("destination %q is not allowed: %s", e.Destination, e.Reason)
}

type hostEntry struct {
	name     string
	port     string
	wildcard bool
}

// Allowlist is a set of permitted destination hosts. Entries are
// hostnames ("github.example.com"), hostnames with a port
// ("k8s.example.com:6443"), subdomain wildcards ("*.example.com", which
// does not match "example.com" itself), IP addresses or CIDR ranges.
//
// Loopback, private and carrier-grade NAT addresses are only reachable
// when an IP or CIDR entry covers them. Link-local (including cloud
// metadata), unspecified and multicast addresses are never reachable.
type Allowlist struct {
	// HTTPSOnly rejects every scheme other than https.
	HTTPSOnly bool

	hosts []hostEntry
	nets  []*net.IPNet
}

// New parses allowlist entries. Empty entries are ignored.
func New(entries ...string) (*Allowlist, error) {
	a := &Allowlist{}

	for _, raw := range entries {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}

		if strings.Contains(e, "/") {
			_, n, err := net.ParseCIDR(e)
			if err != nil {
				return nil, fmt.Errorf("invalid allowed host %q: %w", raw, err)
			}

			a.nets = append(a.nets, n)

			continue
		}

		name, port := e, ""
		if h, p, err := net.SplitHostPort(e); err == nil {
			name, port = h, p
		}

		name = strings.TrimSuffix(strings.Trim(name, "[]"), ".")
		entry := hostEntry{name: name, port: port}

		if strings.HasPrefix(name, "*.") {
			entry.name = strings.TrimPrefix(name, "*")
			entry.wildcard = true
		}

		if entry.name == "" || entry.name == "." || strings.ContainsAny(entry.name, "*@ ") {
			return nil, fmt.Errorf("invalid allowed host %q", raw)
		}

		if ip := net.ParseIP(entry.name); ip != nil {
			entry.name = ip.String()
			a.nets = append(a.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)})
		}

		a.hosts = append(a.hosts, entry)
	}

	return a, nil
}

// Empty reports whether the allowlist permits no destination at all.
func (a *Allowlist) Empty() bool {
	return a == nil || (len(a.hosts) == 0 && len(a.nets) == 0)
}

// CheckURL returns a *NotAllowedError unless u targets an allowed host.
func (a *Allowlist) CheckURL(u *url.URL) error {
	if u == nil {
		return &NotAllowedError{Reason: "missing URL"}
	}

	// Report only the scheme and host: the path, query and fragment may name
	// private resources or carry signed-URL credentials.
	dest := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	deny := func(reason string) error { return &NotAllowedError{Destination: dest, Reason: reason} }

	if a.Empty() {
		return deny("no allowed hosts are configured")
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (a.HTTPSOnly || scheme != "http") {
		return deny(fmt.Sprintf("scheme %q is not allowed", u.Scheme))
	}

	if u.User != nil {
		return deny("URL must not contain user info")
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return deny("URL has no host")
	}

	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}

	if ip := net.ParseIP(host); ip != nil {
		if err := a.CheckIP(ip); err != nil {
			return deny(err.Error())
		}

		for _, n := range a.nets {
			if n.Contains(ip) && a.portAllowed(ip.String(), port) {
				return nil
			}
		}

		return deny("host is not in the allowlist")
	}

	for _, b := range blockedNames {
		if host == b || strings.HasSuffix(host, "."+b) {
			return deny("host refers to a local or metadata service")
		}
	}

	for _, h := range a.hosts {
		nameMatch := host == h.name
		if h.wildcard {
			nameMatch = strings.HasSuffix(host, h.name)
		}

		if nameMatch && (h.port == "" || h.port == port) {
			return nil
		}
	}

	return deny("host is not in the allowlist")
}

// portAllowed reports whether a host entry for the IP restricts it to
// another port. IPs covered only by a CIDR entry allow any port.
func (a *Allowlist) portAllowed(ip, port string) bool {
	restricted := false

	for _, h := range a.hosts {
		if h.name != ip {
			continue
		}

		if h.port == "" || h.port == port {
			return true
		}

		restricted = true
	}

	return !restricted
}

// CheckIP returns an error if a connection to ip is not permitted.
func (a *Allowlist) CheckIP(ip net.IP) error {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if nat64Net.Contains(ip) {
		ip = ip[12:16]
	}

	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || thisNet.Contains(ip) ||
		ip.Equal(net.IPv4bcast) || ip.Equal(awsIPv6MD) || ip.Equal(alibabaMD) {
		return fmt.Errorf("address %s is link-local, metadata, unspecified or multicast", ip)
	}

	if !ip.IsLoopback() && !ip.IsPrivate() && !cgnatNet.Contains(ip) {
		return nil
	}

	if a != nil {
		for _, n := range a.nets {
			if n.Contains(ip) {
				return nil
			}
		}
	}

	return fmt.Errorf("address %s is loopback or private and not explicitly allowed", ip)
}

// DialContext dials like net.Dialer but refuses connections to resolved
// addresses that CheckIP rejects, which also covers DNS rebinding.
func (a *Allowlist) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, addr string, _ syscall.RawConn) error {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return err
			}

			ip := net.ParseIP(host)
			if ip == nil {
				return &NotAllowedError{Destination: addr, Reason: "unresolved address"}
			}

			if err := a.CheckIP(ip); err != nil {
				return &NotAllowedError{Destination: addr, Reason: err.Error()}
			}

			if !a.portAllowed(ip.String(), port) {
				return &NotAllowedError{Destination: addr, Reason: "port is not allowed for this address"}
			}

			return nil
		},
	}

	return d.DialContext(ctx, network, address)
}

// CheckRedirect is an http.Client CheckRedirect func that refuses to
// follow redirects to hosts outside the allowlist.
func (a *Allowlist) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}

	return a.CheckURL(req.URL)
}

// Wrap returns a RoundTripper that refuses requests to hosts outside the
// allowlist before handing them to next.
func (a *Allowlist) Wrap(next http.RoundTripper) http.RoundTripper {
	return &guardedTransport{allowlist: a, next: next}
}

// NewClient returns an http.Client that can only reach allowed hosts. When
// token is set, it is attached as a bearer token only to requests that
// passed the allowlist check, including after redirects.
func (a *Allowlist) NewClient(token string) *http.Client {
	var rt http.RoundTripper = &http.Transport{
		DialContext:           a.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	if token != "" {
		rt = &oauth2.Transport{
			Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token}),
			Base:   rt,
		}
	}

	return &http.Client{Transport: a.Wrap(rt), CheckRedirect: a.CheckRedirect}
}

type guardedTransport struct {
	allowlist *Allowlist
	next      http.RoundTripper
}

func (t *guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.allowlist.CheckURL(req.URL); err != nil {
		if req.Body != nil {
			req.Body.Close()
		}

		return nil, err
	}

	return t.next.RoundTrip(req)
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}

	return n
}
