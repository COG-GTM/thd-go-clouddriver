package kubernetes_test

import (
	. "github.com/homedepot/go-clouddriver/internal/kubernetes"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Provider host validation", func() {
	It("accepts an HTTPS host matching exactly", func() {
		Expect(ValidateProviderHost("https://kube.example.com", []string{"kube.example.com"})).To(Succeed())
	})

	It("accepts a wildcard host match", func() {
		Expect(ValidateProviderHost("https://cluster.kube.example.com", []string{"*.kube.example.com"})).To(Succeed())
	})

	It("does not match a wildcard against the bare suffix", func() {
		err := ValidateProviderHost("https://kube.example.com", []string{"*.kube.example.com"})
		Expect(err).To(MatchError(`provider host "kube.example.com" is not in the allowed hosts list`))
	})

	It("rejects a port mismatch", func() {
		err := ValidateProviderHost("https://kube.example.com:6443", []string{"kube.example.com:443"})
		Expect(err).To(MatchError(`provider host "kube.example.com" is not in the allowed hosts list`))
	})

	It("rejects HTTP", func() {
		Expect(ValidateProviderHost("http://kube.example.com", []string{"kube.example.com"})).
			To(MatchError("provider host must use https"))
	})

	It("rejects userinfo", func() {
		Expect(ValidateProviderHost("https://user:pass@kube.example.com", []string{"kube.example.com"})).
			To(MatchError("provider host must not include userinfo"))
	})

	It("rejects forbidden hosts even when allowlisted", func() {
		for _, host := range []string{
			"https://localhost",
			"https://127.0.0.1",
			"https://169.254.169.254",
			"https://metadata.google.internal",
			"https://[::1]",
		} {
			Expect(ValidateProviderHost(host, []string{"localhost", "127.0.0.1", "169.254.169.254", "metadata.google.internal", "[::1]"})).
				To(MatchError("provider host is not allowed"))
		}
	})

	It("rejects an empty allowlist", func() {
		Expect(ValidateProviderHost("https://kube.example.com", nil)).
			To(MatchError("no kubernetes provider hosts are allowed (set KUBERNETES_PROVIDER_ALLOWED_HOSTS)"))
	})

	It("rejects a host not in the allowlist", func() {
		Expect(ValidateProviderHost("https://kube.example.com", []string{"other.example.com"})).
			To(MatchError(`provider host "kube.example.com" is not in the allowed hosts list`))
	})

	It("parses and normalizes allowed hosts", func() {
		Expect(ParseAllowedHosts(" kube.example.com, *.example.com, , KUBE2.EXAMPLE.COM ")).
			To(Equal([]string{"kube.example.com", "*.example.com", "kube2.example.com"}))
	})
})
