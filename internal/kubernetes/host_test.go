package kubernetes_test

import (
	. "github.com/homedepot/go-clouddriver/internal/kubernetes"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Provider host", func() {
	AfterEach(func() {
		SetAllowedHosts(nil)
	})

	It("rejects an empty allowlist", func() {
		SetAllowedHosts(nil)

		Expect(ValidateHost("good.example.com")).To(MatchError(
			"no allowed provider hosts configured (set KUBERNETES_PROVIDER_ALLOWED_HOSTS)"))
	})

	It("allows an exact host match", func() {
		SetAllowedHosts([]string{"good.example.com"})

		Expect(ValidateHost("https://good.example.com")).To(Succeed())
	})

	It("allows a wildcard host match", func() {
		SetAllowedHosts([]string{"*.example.com"})

		Expect(ValidateHost("api.good.example.com")).To(Succeed())
	})

	It("does not allow the wildcard base domain", func() {
		SetAllowedHosts([]string{"*.example.com"})

		Expect(ValidateHost("example.com")).To(HaveOccurred())
	})

	It("rejects an HTTP scheme", func() {
		SetAllowedHosts([]string{"good.example.com"})

		Expect(ValidateHost("http://good.example.com")).To(MatchError("provider host must use https"))
	})

	It("rejects userinfo", func() {
		SetAllowedHosts([]string{"good.example.com", "evil.example.org"})

		Expect(ValidateHost("https://good.example.com@evil.example.org")).To(HaveOccurred())
	})

	It("rejects a path", func() {
		SetAllowedHosts([]string{"good.example.com"})

		Expect(ValidateHost("https://good.example.com/api")).To(MatchError("provider host must not contain a path"))
	})

	It("rejects an unknown host", func() {
		SetAllowedHosts([]string{"good.example.com"})

		Expect(ValidateHost("unknown.example.com")).To(MatchError(
			`provider host "unknown.example.com" is not in the allowed hosts list`))
	})

	It("allows a host and port without a scheme", func() {
		SetAllowedHosts([]string{"good.example.com"})

		Expect(ValidateHost("good.example.com:6443")).To(Succeed())
	})

	It("matches hosts case-insensitively and normalizes the allowlist", func() {
		SetAllowedHosts([]string{"  GOOD.EXAMPLE.COM  ", ""})

		Expect(AllowedHosts()).To(Equal([]string{"good.example.com"}))
		Expect(ValidateHost("HTTPS://Good.Example.Com")).To(Succeed())
	})
})
