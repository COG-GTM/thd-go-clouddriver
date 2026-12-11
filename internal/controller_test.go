package internal_test

import (
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/homedepot/arcade/pkg/arcadefakes"
	"github.com/homedepot/go-clouddriver/internal"
	"github.com/homedepot/go-clouddriver/internal/hostguard"
	"github.com/homedepot/go-clouddriver/internal/kubernetes"
	"github.com/homedepot/go-clouddriver/internal/kubernetes/kubernetesfakes"
	"github.com/homedepot/go-clouddriver/internal/sql/sqlfakes"
)

var _ = Describe("Controller", func() {
	Describe("#const", func() {
		Expect(internal.DefaultListTimeoutSeconds).To(Equal(10))
		Expect(internal.DefaultChanSize).To(Equal(10))
	})

	var (
		c                        *internal.Controller
		fakeSQLClient            *sqlfakes.FakeClient
		fakeArcadeClient         *arcadefakes.FakeClient
		fakeKubernetesController *kubernetesfakes.FakeController
		fakeKubernetesClient     *kubernetesfakes.FakeClient
		fakeKubernetesClientset  *kubernetesfakes.FakeClientset
		provider                 *kubernetes.Provider
		providers                []*kubernetes.Provider
		err                      error
	)

	BeforeEach(func() {
		fakeSQLClient = &sqlfakes.FakeClient{}
		fakeArcadeClient = &arcadefakes.FakeClient{}
		fakeKubernetesController = &kubernetesfakes.FakeController{}
		fakeKubernetesClient = &kubernetesfakes.FakeClient{}
		fakeKubernetesClientset = &kubernetesfakes.FakeClientset{}

		fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{
			Name:          "test-name",
			Host:          "https://test-host",
			CAData:        "12341234",
			TokenProvider: "test-token-provider",
		}, nil)
		fakeSQLClient.ListKubernetesProvidersReturns([]kubernetes.Provider{
			{
				Name:          "test-name1",
				Host:          "https://test-host1",
				CAData:        "12341234",
				TokenProvider: "test-token-provider1",
			},
			{
				Name:          "test-name2",
				Host:          "https://test-host2",
				CAData:        "56785678",
				TokenProvider: "test-token-provider2",
			},
		}, nil)

		fakeKubernetesController.NewClientReturns(fakeKubernetesClient, nil)
		fakeKubernetesController.NewClientsetReturns(fakeKubernetesClientset, nil)

		c = &internal.Controller{
			KubernetesProviderAllowlist: testProviderAllowlist(),
			ArcadeClient:                fakeArcadeClient,
			KubernetesController:        fakeKubernetesController,
			SQLClient:                   fakeSQLClient,
		}
		log.SetOutput(io.Discard)
	})

	Describe("#KubernetesProvider", func() {
		JustBeforeEach(func() {
			provider, err = c.KubernetesProvider("test-account")
		})

		It("succeeds", func() {
			Expect(err).To(BeNil())
			Expect(provider).ToNot(BeNil())
			Expect(provider.Name).To(Equal("test-name"))
			Expect(provider.Host).To(Equal("https://test-host"))
			Expect(provider.CAData).To(Equal("12341234"))
			Expect(provider.TokenProvider).To(Equal("test-token-provider"))
			Expect(provider.Client).ToNot(BeNil())
			Expect(provider.Clientset).ToNot(BeNil())
			config := fakeKubernetesController.NewClientArgsForCall(0)
			Expect(config.Timeout).To(BeZero())
		})
	})

	Describe("#KubernetesProviderWithTimeout", func() {
		JustBeforeEach(func() {
			provider, err = c.KubernetesProviderWithTimeout("test-account", time.Second*1)
		})

		When("getting the provider from sql returns an error", func() {
			BeforeEach(func() {
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting provider"))
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("internal: error getting kubernetes provider test-account: error getting provider"))
			})
		})

		When("the ca data is bad", func() {
			BeforeEach(func() {
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{
					Host:   "https://test-host",
					CAData: "{}",
				}, nil)
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("internal: error decoding provider CA data: illegal base64 data at input byte 0"))
			})
		})

		When("the provider host is not in the provider allowlist", func() {
			BeforeEach(func() {
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{
					Name:          "test-name",
					Host:          "https://attacker.example.org",
					CAData:        "12341234",
					TokenProvider: "test-token-provider",
				}, nil)
			})

			It("returns an error without fetching or attaching a token", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(ContainSubstring("refusing kubernetes provider test-name"))
				Expect(fakeArcadeClient.TokenCallCount()).To(BeZero())
				Expect(fakeKubernetesController.NewClientCallCount()).To(BeZero())
				Expect(fakeKubernetesController.NewClientsetCallCount()).To(BeZero())
			})
		})

		When("the provider host is the cloud metadata service", func() {
			BeforeEach(func() {
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{
					Name:          "test-name",
					Host:          "https://169.254.169.254",
					CAData:        "12341234",
					TokenProvider: "test-token-provider",
				}, nil)
			})

			It("returns an error without fetching a token", func() {
				Expect(err).ToNot(BeNil())
				Expect(fakeArcadeClient.TokenCallCount()).To(BeZero())
			})
		})

		When("the provider host uses http", func() {
			BeforeEach(func() {
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{
					Name:          "test-name",
					Host:          "http://user:s3cret@test-host",
					CAData:        "12341234",
					TokenProvider: "test-token-provider",
				}, nil)
			})

			It("returns an error without fetching a token", func() {
				Expect(err).ToNot(BeNil())
				Expect(fakeArcadeClient.TokenCallCount()).To(BeZero())
			})

			It("does not echo the stored URL in the error", func() {
				Expect(err.Error()).ToNot(ContainSubstring("s3cret"))
			})
		})

		When("the provider host was stored without a scheme", func() {
			BeforeEach(func() {
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{
					Name:          "test-name",
					Host:          "test-host:6443",
					TokenProvider: "test-token-provider",
				}, nil)
			})

			It("uses it over https", func() {
				Expect(err).To(BeNil())
				config := fakeKubernetesController.NewClientArgsForCall(0)
				Expect(config.Host).To(Equal("https://test-host:6443"))
			})
		})

		When("no provider allowlist is configured", func() {
			BeforeEach(func() {
				c.KubernetesProviderAllowlist = nil
			})

			It("refuses every provider without fetching a token", func() {
				Expect(err).ToNot(BeNil())
				Expect(fakeArcadeClient.TokenCallCount()).To(BeZero())
			})
		})

		When("the client follows a redirect to a foreign host", func() {
			It("refuses the request before it is sent", func() {
				Expect(err).To(BeNil())
				config := fakeKubernetesController.NewClientArgsForCall(0)
				Expect(config.WrapTransport).ToNot(BeNil())
				sent := false
				rt := config.WrapTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
					sent = true
					return nil, nil
				}))
				req, _ := http.NewRequest(http.MethodGet, "https://attacker.example.org/api/v1/namespaces", nil)
				req.Header.Set("Authorization", "Bearer token")
				_, err := rt.RoundTrip(req)
				Expect(err).ToNot(BeNil())
				Expect(sent).To(BeFalse())
			})
		})

		When("the client follows a redirect to another port on the provider host", func() {
			It("refuses the request before the token is sent", func() {
				Expect(err).To(BeNil())
				config := fakeKubernetesController.NewClientArgsForCall(0)
				sent := false
				rt := config.WrapTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
					sent = true
					return nil, nil
				}))
				req, _ := http.NewRequest(http.MethodGet, "https://test-host:8443/api/v1/namespaces", nil)
				_, err := rt.RoundTrip(req)
				Expect(err).ToNot(BeNil())
				Expect(sent).To(BeFalse())
			})
		})

		When("the client follows a redirect to another allowed host", func() {
			It("refuses the request before the token is sent", func() {
				Expect(err).To(BeNil())
				config := fakeKubernetesController.NewClientArgsForCall(0)
				sent := false
				rt := config.WrapTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
					sent = true
					return nil, nil
				}))
				req, _ := http.NewRequest(http.MethodGet, "https://test-host1/api/v1/namespaces", nil)
				_, err := rt.RoundTrip(req)
				Expect(err).ToNot(BeNil())
				Expect(sent).To(BeFalse())
			})
		})

		When("getting the arcade token returns an error", func() {
			BeforeEach(func() {
				fakeArcadeClient.TokenReturns("", errors.New("error getting token"))
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("internal: error getting token from arcade for provider test-token-provider: error getting token"))
			})
		})

		When("generating a new client returns an error", func() {
			BeforeEach(func() {
				fakeKubernetesController.NewClientReturns(nil, errors.New("error generating client"))
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("internal: error creating new kubernetes client: error generating client"))
			})
		})

		When("generating a new clientset returns an error", func() {
			BeforeEach(func() {
				fakeKubernetesController.NewClientsetReturns(nil, errors.New("error generating clientset"))
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("internal: error creating new kubernetes clientset: error generating clientset"))
			})
		})

		It("succeeds", func() {
			Expect(err).To(BeNil())
			Expect(provider).ToNot(BeNil())
			Expect(provider.Name).To(Equal("test-name"))
			Expect(provider.Host).To(Equal("https://test-host"))
			Expect(provider.CAData).To(Equal("12341234"))
			Expect(provider.TokenProvider).To(Equal("test-token-provider"))
			Expect(provider.Client).ToNot(BeNil())
			Expect(provider.Clientset).ToNot(BeNil())
			config := fakeKubernetesController.NewClientArgsForCall(0)
			Expect(config.Timeout).To(Equal(time.Second * 1))
		})
	})

	Describe("#KubernetesProvidersForAccountswithTimeout", func() {
		var accounts []string

		BeforeEach(func() {
			accounts = []string{
				"test-name1",
				"test-name2",
			}
		})

		JustBeforeEach(func() {
			providers, err = c.KubernetesProvidersForAccountsWithTimeout(accounts, time.Second*1)
		})

		When("listing the providers from sql returns an error", func() {
			BeforeEach(func() {
				fakeSQLClient.ListKubernetesProvidersReturns([]kubernetes.Provider{}, errors.New("error listing providers"))
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("internal: error listing kubernetes providers: error listing providers"))
			})
		})

		When("the ca data is bad", func() {
			BeforeEach(func() {
				fakeSQLClient.ListKubernetesProvidersReturns([]kubernetes.Provider{
					{
						Name:   "test-name1",
						Host:   "https://test-host1",
						CAData: "{}",
					},
					{
						Name:   "test-name2",
						Host:   "https://test-host2",
						CAData: "12341234",
					},
				}, nil)
			})

			It("continues and returns an empty list", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(1))
			})
		})

		When("getting the arcade token returns an error", func() {
			BeforeEach(func() {
				fakeArcadeClient.TokenReturns("", errors.New("error getting token"))
			})

			It("continues and returns an empty list", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(0))
			})
		})

		When("generating a new client returns an error", func() {
			BeforeEach(func() {
				fakeKubernetesController.NewClientReturns(nil, errors.New("error generating client"))
			})

			It("continues and returns an empty list", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(0))
			})
		})

		When("generating a new clientset returns an error", func() {
			BeforeEach(func() {
				fakeKubernetesController.NewClientsetReturns(nil, errors.New("error generating clientset"))
			})

			It("continues and returns an empty list", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(0))
			})
		})

		When("a provider host is not in the provider allowlist", func() {
			BeforeEach(func() {
				fakeSQLClient.ListKubernetesProvidersReturns([]kubernetes.Provider{
					{
						Name:          "test-name1",
						Host:          "https://attacker.example.org",
						CAData:        "12341234",
						TokenProvider: "test-token-provider1",
					},
					{
						Name:          "test-name2",
						Host:          "https://test-host2",
						CAData:        "56785678",
						TokenProvider: "test-token-provider2",
					},
				}, nil)
			})

			It("skips it without fetching its token", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(1))
				Expect(providers[0].Name).To(Equal("test-name2"))
				Expect(fakeArcadeClient.TokenCallCount()).To(Equal(1))
				Expect(fakeArcadeClient.TokenArgsForCall(0)).To(Equal("test-token-provider2"))
			})
		})

		When("a subset of accounts are requested", func() {
			BeforeEach(func() {
				accounts = []string{
					"test-name2",
				}
			})

			It("only returns the requested providers", func() {
				Expect(err).To(BeNil())
				Expect(providers).ToNot(BeNil())
				Expect(providers).To(HaveLen(1))
				Expect(providers[0]).ToNot(BeNil())
				Expect(providers[0].Name).To(Equal("test-name2"))
				Expect(providers[0].Host).To(Equal("https://test-host2"))
				Expect(providers[0].CAData).To(Equal("56785678"))
				Expect(providers[0].TokenProvider).To(Equal("test-token-provider2"))
				Expect(providers[0].Client).ToNot(BeNil())
				Expect(providers[0].Clientset).ToNot(BeNil())
				config := fakeKubernetesController.NewClientArgsForCall(0)
				Expect(config.Timeout).To(Equal(time.Second * 1))
			})
		})

		It("succeeds", func() {
			Expect(err).To(BeNil())
			Expect(providers).ToNot(BeNil())
			Expect(providers).To(HaveLen(2))
			Expect(providers[0]).ToNot(BeNil())
			Expect(providers[1]).ToNot(BeNil())
			Expect(providers[0].Name).To(Equal("test-name1"))
			Expect(providers[0].Host).To(Equal("https://test-host1"))
			Expect(providers[0].CAData).To(Equal("12341234"))
			Expect(providers[0].TokenProvider).To(Equal("test-token-provider1"))
			Expect(providers[0].Client).ToNot(BeNil())
			Expect(providers[0].Clientset).ToNot(BeNil())
			Expect(providers[1].Name).To(Equal("test-name2"))
			Expect(providers[1].Host).To(Equal("https://test-host2"))
			Expect(providers[1].CAData).To(Equal("56785678"))
			Expect(providers[1].TokenProvider).To(Equal("test-token-provider2"))
			Expect(providers[1].Client).ToNot(BeNil())
			Expect(providers[1].Clientset).ToNot(BeNil())
			config := fakeKubernetesController.NewClientArgsForCall(0)
			Expect(config.Timeout).To(Equal(time.Second * 1))
			config = fakeKubernetesController.NewClientArgsForCall(1)
			Expect(config.Timeout).To(Equal(time.Second * 1))
		})
	})

	Describe("#AllKubernetesProvidersWithTimeout", func() {
		JustBeforeEach(func() {
			providers, err = c.AllKubernetesProvidersWithTimeout(time.Second * 1)
		})

		When("listing the providers from sql returns an error", func() {
			BeforeEach(func() {
				fakeSQLClient.ListKubernetesProvidersReturns([]kubernetes.Provider{}, errors.New("error listing providers"))
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("internal: error listing kubernetes providers: error listing providers"))
			})
		})

		When("the ca data is bad", func() {
			BeforeEach(func() {
				fakeSQLClient.ListKubernetesProvidersReturns([]kubernetes.Provider{
					{
						Host:   "https://test-host",
						CAData: "{}",
					},
				}, nil)
			})

			It("continues and returns an empty list", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(0))
				Expect(fakeArcadeClient.TokenCallCount()).To(BeZero())
			})
		})

		When("getting the arcade token returns an error", func() {
			BeforeEach(func() {
				fakeArcadeClient.TokenReturns("", errors.New("error getting token"))
			})

			It("continues and returns an empty list", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(0))
			})
		})

		When("generating a new client returns an error", func() {
			BeforeEach(func() {
				fakeKubernetesController.NewClientReturns(nil, errors.New("error generating client"))
			})

			It("continues and returns an empty list", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(0))
			})
		})

		When("generating a new clientset returns an error", func() {
			BeforeEach(func() {
				fakeKubernetesController.NewClientsetReturns(nil, errors.New("error generating clientset"))
			})

			It("continues and returns an empty list", func() {
				Expect(err).To(BeNil())
				Expect(providers).To(HaveLen(0))
			})
		})

		It("succeeds", func() {
			Expect(err).To(BeNil())
			Expect(providers).ToNot(BeNil())
			Expect(providers).To(HaveLen(2))
			Expect(providers[0]).ToNot(BeNil())
			Expect(providers[1]).ToNot(BeNil())
			Expect(providers[0].Name).To(Equal("test-name1"))
			Expect(providers[0].Host).To(Equal("https://test-host1"))
			Expect(providers[0].CAData).To(Equal("12341234"))
			Expect(providers[0].TokenProvider).To(Equal("test-token-provider1"))
			Expect(providers[0].Client).ToNot(BeNil())
			Expect(providers[0].Clientset).ToNot(BeNil())
			Expect(providers[1].Name).To(Equal("test-name2"))
			Expect(providers[1].Host).To(Equal("https://test-host2"))
			Expect(providers[1].CAData).To(Equal("56785678"))
			Expect(providers[1].TokenProvider).To(Equal("test-token-provider2"))
			Expect(providers[1].Client).ToNot(BeNil())
			Expect(providers[1].Clientset).ToNot(BeNil())
			config := fakeKubernetesController.NewClientArgsForCall(0)
			Expect(config.Timeout).To(Equal(time.Second * 1))
			config = fakeKubernetesController.NewClientArgsForCall(1)
			Expect(config.Timeout).To(Equal(time.Second * 1))
		})
	})
})

func testProviderAllowlist() *hostguard.Allowlist {
	allowlist, err := hostguard.New("test-host", "test-host1", "test-host2", "test-host3", "host1", "host2", "*.example.com")
	if err != nil {
		panic(err)
	}

	allowlist.HTTPSOnly = true

	return allowlist
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
