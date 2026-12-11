package hostguard_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"

	. "github.com/homedepot/go-clouddriver/internal/hostguard"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// recordingServer counts requests and remembers the last Authorization header.
type recordingServer struct {
	*httptest.Server
	requests atomic.Int32
	auth     atomic.Value
}

func newRecordingServer(handler http.HandlerFunc) *recordingServer {
	rs := &recordingServer{}
	rs.auth.Store("")
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.requests.Add(1)
		rs.auth.Store(r.Header.Get("Authorization"))

		if handler != nil {
			handler(w, r)
		}
	}))

	return rs
}

var _ = Describe("Allowlist", func() {
	var (
		allowlist *Allowlist
		err       error
	)

	Describe("#New", func() {
		It("rejects invalid entries", func() {
			_, err = New("10.0.0.0/33")
			Expect(err).ToNot(BeNil())
			_, err = New("user@host")
			Expect(err).ToNot(BeNil())
			_, err = New("*")
			Expect(err).ToNot(BeNil())
		})

		It("ignores empty entries", func() {
			allowlist, err = New("", "  ")
			Expect(err).To(BeNil())
			Expect(allowlist.Empty()).To(BeTrue())
		})
	})

	Describe("#CheckURL", func() {
		BeforeEach(func() {
			allowlist, err = New("github.example.com", "k8s.example.com:6443", "*.corp.example.com", "10.1.2.3", "192.168.10.0/24")
			Expect(err).To(BeNil())
		})

		DescribeTable("allowed destinations",
			func(raw string) {
				u, _ := url.Parse(raw)
				Expect(allowlist.CheckURL(u)).To(Succeed())
			},
			Entry("exact host", "https://github.example.com/org/repo"),
			Entry("exact host, http", "http://github.example.com/file"),
			Entry("case and trailing dot", "https://GitHub.Example.com./org/repo"),
			Entry("host with matching port", "https://k8s.example.com:6443"),
			Entry("wildcard subdomain", "https://a.b.corp.example.com/x"),
			Entry("explicit private IP", "https://10.1.2.3"),
			Entry("private IP inside allowed CIDR", "https://192.168.10.7:6443"),
		)

		DescribeTable("refused destinations",
			func(raw string) {
				u, _ := url.Parse(raw)
				err := allowlist.CheckURL(u)
				Expect(err).ToNot(BeNil())
				var nae *NotAllowedError
				Expect(errors.As(err, &nae)).To(BeTrue())
			},
			Entry("foreign host", "https://attacker.example.org/archive/master.tar.gz"),
			Entry("suffix lookalike", "https://github.example.com.attacker.org/"),
			Entry("prefix lookalike", "https://evilgithub.example.com/"),
			Entry("userinfo smuggling", "https://github.example.com@attacker.example.org/"),
			Entry("userinfo on allowed host", "https://user:pass@github.example.com/"),
			Entry("wrong port", "https://k8s.example.com:8443"),
			Entry("default port for host pinned to 6443", "https://k8s.example.com"),
			Entry("wildcard does not match apex", "https://corp.example.com/"),
			Entry("unsupported scheme", "file:///etc/passwd"),
			Entry("gopher scheme", "gopher://github.example.com/"),
			Entry("no host", "https:///path"),
			Entry("loopback", "http://127.0.0.1:8080/"),
			Entry("loopback IPv6", "http://[::1]/"),
			Entry("localhost name", "http://localhost/"),
			Entry("private IP not listed", "https://10.9.9.9/"),
			Entry("private IP outside CIDR", "https://192.168.11.1/"),
			Entry("AWS/GCP/Azure metadata", "http://169.254.169.254/latest/meta-data/"),
			Entry("GCP metadata name", "http://metadata.google.internal/computeMetadata/v1/"),
			Entry("AWS IPv6 metadata", "http://[fd00:ec2::254]/"),
			Entry("IPv4-mapped IPv6 metadata", "http://[::ffff:169.254.169.254]/"),
			Entry("NAT64 metadata", "http://[64:ff9b::a9fe:a9fe]/"),
			Entry("unspecified", "http://0.0.0.0/"),
			Entry("carrier-grade NAT (Alibaba metadata)", "http://100.100.100.200/"),
		)

		It("refuses everything when no hosts are configured", func() {
			empty, _ := New()
			u, _ := url.Parse("https://github.com/")
			Expect(empty.CheckURL(u)).ToNot(Succeed())

			var nilAllowlist *Allowlist
			Expect(nilAllowlist.CheckURL(u)).ToNot(Succeed())
		})

		It("refuses http when HTTPSOnly is set", func() {
			allowlist.HTTPSOnly = true
			u, _ := url.Parse("http://github.example.com/")
			Expect(allowlist.CheckURL(u)).ToNot(Succeed())
		})

		It("never allows link-local even when a CIDR covers it", func() {
			allowlist, _ = New("169.254.0.0/16", "0.0.0.0/0")
			u, _ := url.Parse("http://169.254.169.254/")
			Expect(allowlist.CheckURL(u)).ToNot(Succeed())
		})

		It("never allows Alibaba Cloud metadata even when a CIDR covers it", func() {
			allowlist, _ = New("100.64.0.0/10")
			Expect(allowlist.CheckIP(net.ParseIP("100.100.100.201"))).To(Succeed())
			Expect(allowlist.CheckIP(net.ParseIP("100.100.100.200"))).ToNot(Succeed())
		})
	})

	Describe("#CheckIP", func() {
		It("allows public addresses and refuses internal ones", func() {
			allowlist, _ = New("github.com")
			Expect(allowlist.CheckIP(net.ParseIP("140.82.112.3"))).To(Succeed())
			Expect(allowlist.CheckIP(net.ParseIP("127.0.0.1"))).ToNot(Succeed())
			Expect(allowlist.CheckIP(net.ParseIP("10.0.0.1"))).ToNot(Succeed())
			Expect(allowlist.CheckIP(net.ParseIP("169.254.169.254"))).ToNot(Succeed())
			Expect(allowlist.CheckIP(net.ParseIP("::1"))).ToNot(Succeed())
		})
	})

	Describe("#NewClient", func() {
		var (
			allowed *recordingServer
			foreign *recordingServer
			client  *http.Client
		)

		BeforeEach(func() {
			foreign = newRecordingServer(nil)
			allowed = newRecordingServer(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirect" {
					http.Redirect(w, r, foreign.URL+"/stolen", http.StatusFound)
				}
			})
			// Loopback test servers are only reachable because the exact
			// host:port of the allowed server is listed.
			allowlist, err = New(allowed.Server.Listener.Addr().String())
			Expect(err).To(BeNil())
			client = allowlist.NewClient("stored-token")
		})

		AfterEach(func() {
			allowed.Close()
			foreign.Close()
		})

		It("sends the token to the allowed host", func() {
			resp, err := client.Get(allowed.URL + "/ok")
			Expect(err).To(BeNil())
			resp.Body.Close()
			Expect(allowed.requests.Load()).To(BeEquivalentTo(1))
			Expect(allowed.auth.Load()).To(Equal("Bearer stored-token"))
		})

		It("refuses a foreign host without sending the token", func() {
			_, err := client.Get(foreign.URL + "/stolen")
			Expect(err).ToNot(BeNil())
			var nae *NotAllowedError
			Expect(errors.As(err, &nae)).To(BeTrue())
			Expect(foreign.requests.Load()).To(BeZero())
		})

		It("does not follow a redirect off the allowed host", func() {
			_, err := client.Get(allowed.URL + "/redirect")
			Expect(err).ToNot(BeNil())
			var nae *NotAllowedError
			Expect(errors.As(err, &nae)).To(BeTrue())
			Expect(allowed.requests.Load()).To(BeEquivalentTo(1))
			Expect(foreign.requests.Load()).To(BeZero())
		})

		It("does not echo the redirect target's path or query string in the error", func() {
			allowed.Close()
			allowed = newRecordingServer(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, foreign.URL+"/private-bucket/file?X-Amz-Signature=secret-sig#frag", http.StatusFound)
			})
			allowlist, err = New(allowed.Server.Listener.Addr().String())
			Expect(err).To(BeNil())
			_, err := allowlist.NewClient("").Get(allowed.URL + "/redirect")
			var nae *NotAllowedError
			Expect(errors.As(err, &nae)).To(BeTrue())
			Expect(nae.Error()).ToNot(ContainSubstring("secret-sig"))
			Expect(nae.Error()).ToNot(ContainSubstring("frag"))
			Expect(nae.Error()).ToNot(ContainSubstring("private-bucket"))
		})

		It("refuses to dial internal addresses an allowed name resolves to", func() {
			// "allowed.test" is allowlisted by name, but the dialer still
			// refuses loopback addresses that are not explicitly listed.
			rebinding, _ := New("allowed.test")
			transport := &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return rebinding.DialContext(ctx, network, foreign.Server.Listener.Addr().String())
				},
			}
			c := &http.Client{Transport: rebinding.Wrap(transport), CheckRedirect: rebinding.CheckRedirect}
			_, err := c.Get("http://allowed.test/")
			Expect(err).ToNot(BeNil())
			var nae *NotAllowedError
			Expect(errors.As(err, &nae)).To(BeTrue())
			Expect(foreign.requests.Load()).To(BeZero())
		})
	})

	Describe("#DialContext", func() {
		var server *recordingServer

		BeforeEach(func() {
			server = newRecordingServer(nil)
		})

		AfterEach(func() {
			server.Close()
		})

		It("allows an explicitly listed address on any port", func() {
			allowlist, _ = New("127.0.0.1")
			conn, err := allowlist.DialContext(context.Background(), "tcp", server.Listener.Addr().String())
			Expect(err).To(BeNil())
			conn.Close()
		})

		It("refuses ports an IP entry does not list", func() {
			allowlist, _ = New("127.0.0.1:1")
			_, err := allowlist.DialContext(context.Background(), "tcp", server.Listener.Addr().String())
			var nae *NotAllowedError
			Expect(errors.As(err, &nae)).To(BeTrue())
			Expect(nae.Reason).To(ContainSubstring("port"))
		})
	})

	Describe("#Wrap", func() {
		It("refuses requests to foreign hosts before calling the next RoundTripper", func() {
			allowlist, _ = New("k8s.example.com")
			called := false
			rt := allowlist.Wrap(roundTripperFunc(func(*http.Request) (*http.Response, error) {
				called = true
				return nil, nil
			}))
			req, _ := http.NewRequest(http.MethodGet, "https://attacker.example.org/api", nil)
			_, err := rt.RoundTrip(req)
			Expect(err).ToNot(BeNil())
			Expect(called).To(BeFalse())
		})
	})
})

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
