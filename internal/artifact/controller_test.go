package artifact_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"cloud.google.com/go/storage"
	"github.com/google/go-github/v32/github"
	. "github.com/homedepot/go-clouddriver/internal/artifact"
	"github.com/homedepot/go-clouddriver/internal/helm"
	"github.com/homedepot/go-clouddriver/internal/hostguard"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Controller", func() {
	var (
		cc  CredentialsController
		err error
		dir string
	)

	BeforeEach(func() {
		dir = "test"
		log.SetOutput(io.Discard)
	})

	Describe("#NewCredentialsController", func() {
		JustBeforeEach(func() {
			cc, err = NewCredentialsController(dir)
		})

		When("the directory does not exist", func() {
			BeforeEach(func() {
				dir = "i-dont-exist"
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("open i-dont-exist: no such file or directory"))
			})
		})

		When("a file exists with bad json", func() {
			var tmpFile *os.File

			BeforeEach(func() {
				tmpFile, err = os.CreateTemp("test", "cred*.json")
			})

			AfterEach(func() {
				os.Remove(tmpFile.Name())
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("unexpected end of JSON input"))
			})
		})

		When("a file exists without specifying a credential name", func() {
			var tmpFile *os.File

			BeforeEach(func() {
				tmpFile, err = os.CreateTemp("test", "cred*.json")
				_, err = tmpFile.WriteString("{}")
				Expect(err).To(BeNil())
			})

			AfterEach(func() {
				os.Remove(tmpFile.Name())
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(HavePrefix("no \"name\" found in artifact config file test/cred"))
			})
		})

		When("a duplicate credential exists", func() {
			var tmpFile *os.File

			BeforeEach(func() {
				tmpFile, err = os.CreateTemp("test", "cred*.json")
				_, err = tmpFile.WriteString(`{
					"name": "helm-test"
				}`)
				Expect(err).To(BeNil())
			})

			AfterEach(func() {
				os.Remove(tmpFile.Name())
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(HavePrefix("duplicate artifact credential listed: helm-test"))
			})
		})

		When("a type gcs/object with keyfile that does not exist", func() {
			var tmpFile *os.File

			BeforeEach(func() {
				tmpFile, err = os.CreateTemp("test", "gcs-fake.json")
				_, err = tmpFile.WriteString(`{
					"name": "gcs-fake",
					"types": [
					  "gcs/object"
					],
					"jsonPath": "fake.json"
				}`)
				Expect(err).To(BeNil())
			})

			AfterEach(func() {
				os.Remove(tmpFile.Name())
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal(`dialing: cannot read credentials file: open fake.json: no such file or directory`))
			})
		})

		When("a enterprise github/file artifact does not set the baseURL", func() {
			var tmpFile *os.File

			BeforeEach(func() {
				tmpFile, err = os.CreateTemp("test", "cred*.json")
				_, err = tmpFile.WriteString(`{
          "enterprise": true,
					"name": "github.example2.com",
					"types": [
					  "github/file"
					]
				}`)
				Expect(err).To(BeNil())
			})

			AfterEach(func() {
				os.Remove(tmpFile.Name())
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(HavePrefix(`github file github.example2.com missing required "baseURL" attribute`))
			})
		})

		When("a enterprise github/file artifact does not set the baseURL correctly", func() {
			var tmpFile *os.File

			BeforeEach(func() {
				tmpFile, err = os.CreateTemp("test", "cred*.json")
				_, err = tmpFile.WriteString(`{
          "baseURL": ":haha",
          "enterprise": true,
					"name": "github.example2.com",
					"types": [
					  "github/file"
					]
				}`)
				Expect(err).To(BeNil())
			})

			AfterEach(func() {
				os.Remove(tmpFile.Name())
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(HavePrefix(`parse ":haha": missing protocol scheme`))
			})
		})

		When("a type helm/chart is missing the repository attribute", func() {
			var tmpFile *os.File

			BeforeEach(func() {
				tmpFile, err = os.CreateTemp("test", "cred*.json")
				_, err = tmpFile.WriteString(`{
					"name": "helm-test2",
					"types": [
					  "helm/chart"
					]
				}`)
				Expect(err).To(BeNil())
			})

			AfterEach(func() {
				os.Remove(tmpFile.Name())
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(HavePrefix(`helm chart helm-test2 missing required "repository" attribute`))
			})
		})

		When("it succeeds", func() {
			It("succeeds", func() {
				Expect(err).To(BeNil())
			})
		})
	})

	Describe("#ListArtifactCredentialsNamesAndTypes", func() {
		var artifactCredentials []Credentials

		BeforeEach(func() {
			cc, err = NewCredentialsController(dir)
			Expect(err).To(BeNil())
		})

		JustBeforeEach(func() {
			artifactCredentials = cc.ListArtifactCredentialsNamesAndTypes()
		})

		When("it succeeds", func() {
			It("succeeds", func() {
				Expect(artifactCredentials).To(HaveLen(14))
				for _, ac := range artifactCredentials {
					Expect(ac.Repository).To(BeEmpty())
					Expect(ac.Token).To(BeEmpty())
					Expect(ac.BaseURL).To(BeEmpty())
				}
			})
		})
	})

	Describe("#GCSClientForAccountName", func() {
		var (
			storageClient *storage.Client
			accountName   string
		)

		BeforeEach(func() {
			accountName = "gcs-spinnaker"
			cc, err = NewCredentialsController(dir)
			Expect(err).To(BeNil())
		})

		JustBeforeEach(func() {
			storageClient, err = cc.GCSClientForAccountName(accountName)
		})

		When("the account name does not exist in the cache", func() {
			BeforeEach(func() {
				accountName = "fake"
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("gcs account fake not found"))
			})
		})

		When("it succeeds", func() {
			It("succeeds", func() {
				Expect(err).To(BeNil())
				Expect(storageClient).ToNot(BeNil())
			})
		})
	})

	Describe("#GitClientForAccountName", func() {
		var (
			gitClient   *github.Client
			accountName string
		)

		BeforeEach(func() {
			accountName = "github.com"
			cc, err = NewCredentialsController(dir)
			Expect(err).To(BeNil())
		})

		JustBeforeEach(func() {
			gitClient, err = cc.GitClientForAccountName(accountName)
		})

		When("the account name does not exist in the cache", func() {
			BeforeEach(func() {
				accountName = "fake"
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("git account fake not found"))
			})
		})

		When("it succeeds", func() {
			It("succeeds", func() {
				Expect(err).To(BeNil())
				Expect(gitClient).ToNot(BeNil())
			})
		})

		When("the base URL redirects to another origin", func() {
			var origin, attacker *httptest.Server
			var originRequests, attackerRequests *int
			var attackerAuth *string

			BeforeEach(func() {
				attacker, attackerRequests, attackerAuth = newCapturingServer()
				origin, originRequests, _ = newCapturingServer(func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, attacker.URL+"/stolen", http.StatusFound)
				})
				dir = writeCredentials(fmt.Sprintf(`{"name": "ghe-file", "types": ["github/file"], "enterprise": true, "token": "fake-token", "baseURL": "%s"}`,
					origin.URL))
				accountName = "ghe-file"
				cc, err = NewCredentialsController(dir)
				Expect(err).To(BeNil())
			})

			AfterEach(func() {
				origin.Close()
				attacker.Close()
			})

			It("follows a redirect that only changes the hostname case", func() {
				same, sameRequests, sameAuth := newCapturingServer(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/ok" {
						http.Redirect(w, r, "http://LOCALHOST:"+r.Host[strings.LastIndex(r.Host, ":")+1:]+"/ok", http.StatusFound)
					}
				})
				defer same.Close()

				dir = writeCredentials(fmt.Sprintf(`{"name": "ghe-same", "types": ["github/file"], "enterprise": true, "token": "fake-token", "baseURL": "%s"}`,
					strings.Replace(same.URL, "127.0.0.1", "localhost", 1)))
				cc, err = NewCredentialsController(dir)
				Expect(err).To(BeNil())
				sameClient, err := cc.GitClientForAccountName("ghe-same")
				Expect(err).To(BeNil())

				req, err := sameClient.NewRequest(http.MethodGet, "repos/o/r/contents/f", nil)
				Expect(err).To(BeNil())
				_, err = sameClient.Do(context.Background(), req, nil)
				Expect(err).To(BeNil())
				Expect(*sameRequests).To(Equal(2))
				Expect(*sameAuth).To(Equal("Bearer fake-token"))
			})

			It("does not follow the redirect or send the token", func() {
				req, err := gitClient.NewRequest(http.MethodGet, "repos/o/r/contents/f", nil)
				Expect(err).To(BeNil())
				_, err = gitClient.Do(context.Background(), req, nil)
				Expect(err).ToNot(BeNil())
				var nae *hostguard.NotAllowedError
				Expect(errors.As(err, &nae)).To(BeTrue())
				Expect(*originRequests).To(Equal(1))
				Expect(*attackerRequests).To(BeZero())
				Expect(*attackerAuth).To(BeEmpty())
			})
		})
	})

	Describe("#GitRepoClientForAccountName", func() {
		var (
			gitRepoClient *http.Client
			accountName   string
		)

		BeforeEach(func() {
			accountName = "github-spinnaker"
			cc, err = NewCredentialsController(dir)
			Expect(err).To(BeNil())
		})

		JustBeforeEach(func() {
			gitRepoClient, err = cc.GitRepoClientForAccountName(accountName)
		})

		When("the account name does not exist in the cache", func() {
			BeforeEach(func() {
				accountName = "fake"
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("git/repo account fake not found"))
			})
		})

		When("the account requires token authorization", func() {
			BeforeEach(func() {
				accountName = "ghe-spinnaker"
			})

			It("succeeds", func() {
				Expect(err).To(BeNil())
				Expect(gitRepoClient).ToNot(BeNil())
			})

			It("refuses a caller-supplied host outside the account configuration without sending the token", func() {
				attacker, requests, auth := newCapturingServer()
				defer attacker.Close()

				_, err := gitRepoClient.Get(attacker.URL + "/archive/master.tar.gz")
				Expect(err).ToNot(BeNil())
				var nae *hostguard.NotAllowedError
				Expect(errors.As(err, &nae)).To(BeTrue())
				Expect(*requests).To(BeZero())
				Expect(*auth).To(BeEmpty())
			})

			It("refuses the cloud metadata service", func() {
				_, err := gitRepoClient.Get("http://169.254.169.254/latest/meta-data/archive/master.tar.gz")
				Expect(err).ToNot(BeNil())
				var nae *hostguard.NotAllowedError
				Expect(errors.As(err, &nae)).To(BeTrue())
			})
		})

		When("the account configures allowedHosts", func() {
			var allowed, attacker *httptest.Server
			var allowedRequests, attackerRequests *int
			var allowedAuth, attackerAuth *string

			BeforeEach(func() {
				attacker, attackerRequests, attackerAuth = newCapturingServer()
				allowed, allowedRequests, allowedAuth = newCapturingServer(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/redirect/archive/master.tar.gz" {
						http.Redirect(w, r, attacker.URL+"/stolen", http.StatusFound)
					}
				})
				dir = writeCredentials(fmt.Sprintf(`{"name": "allowed-git-repo", "types": ["git/repo"], "token": "fake-token", "allowedHosts": ["%s"]}`,
					allowed.Listener.Addr().String()))
				accountName = "allowed-git-repo"
				cc, err = NewCredentialsController(dir)
				Expect(err).To(BeNil())
			})

			AfterEach(func() {
				allowed.Close()
				attacker.Close()
			})

			It("sends the token to the configured host", func() {
				resp, err := gitRepoClient.Get(allowed.URL + "/repo/archive/master.tar.gz")
				Expect(err).To(BeNil())
				resp.Body.Close()
				Expect(*allowedRequests).To(Equal(1))
				Expect(*allowedAuth).To(Equal("Bearer fake-token"))
			})

			It("refuses other hosts without sending the token", func() {
				_, err := gitRepoClient.Get(attacker.URL + "/repo/archive/master.tar.gz")
				Expect(err).ToNot(BeNil())
				Expect(*attackerRequests).To(BeZero())
				Expect(*attackerAuth).To(BeEmpty())
			})

			It("does not follow redirects off the configured host", func() {
				_, err := gitRepoClient.Get(allowed.URL + "/redirect/archive/master.tar.gz")
				Expect(err).ToNot(BeNil())
				var nae *hostguard.NotAllowedError
				Expect(errors.As(err, &nae)).To(BeTrue())
				Expect(*allowedRequests).To(Equal(1))
				Expect(*attackerRequests).To(BeZero())
			})
		})

		When("the account's baseURL is github.com", func() {
			BeforeEach(func() {
				dir = writeCredentials(`{"name": "github-git-repo", "types": ["git/repo"], "token": "fake-token", "baseURL": "https://github.com"}`)
				accountName = "github-git-repo"
				cc, err = NewCredentialsController(dir)
				Expect(err).To(BeNil())
			})

			It("allows GitHub's archive download host", func() {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://codeload.github.com/o/r/tar.gz/master", nil)
				_, err := gitRepoClient.Do(req)
				var nae *hostguard.NotAllowedError
				Expect(errors.As(err, &nae)).To(BeFalse())
				Expect(errors.Is(err, context.Canceled)).To(BeTrue())
			})
		})

		When("the account has an invalid allowedHosts entry", func() {
			BeforeEach(func() {
				dir = writeCredentials(`{"name": "bad", "types": ["git/repo"], "allowedHosts": ["10.0.0.0/99"]}`)
			})

			It("returns an error", func() {
				_, err = NewCredentialsController(dir)
				Expect(err).ToNot(BeNil())
			})
		})

		When("it succeeds", func() {
			It("succeeds", func() {
				Expect(err).To(BeNil())
				Expect(gitRepoClient).ToNot(BeNil())
			})
		})
	})

	Describe("#HelmClientForAccountName", func() {
		var (
			helmClient  helm.Client
			accountName string
		)

		BeforeEach(func() {
			accountName = "helm-test"
			cc, err = NewCredentialsController(dir)
			Expect(err).To(BeNil())
		})

		JustBeforeEach(func() {
			helmClient, err = cc.HelmClientForAccountName(accountName)
		})

		When("the account name does not exist in the cache", func() {
			BeforeEach(func() {
				accountName = "fake"
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("helm account fake not found"))
			})
		})

		When("it succeeds", func() {
			It("succeeds", func() {
				Expect(err).To(BeNil())
				Expect(helmClient).ToNot(BeNil())
			})
		})
	})

	Describe("#HTTPClientForAccountName", func() {
		var (
			httpClient  *http.Client
			accountName string
		)

		BeforeEach(func() {
			accountName = "http"
			cc, err = NewCredentialsController(dir)
			Expect(err).To(BeNil())
		})

		JustBeforeEach(func() {
			httpClient, err = cc.HTTPClientForAccountName(accountName)
		})

		When("the account name does not exist in the cache", func() {
			BeforeEach(func() {
				accountName = "fake"
			})

			It("returns an error", func() {
				Expect(err).ToNot(BeNil())
				Expect(err.Error()).To(Equal("http account fake not found"))
			})
		})

		When("the account lists github.com", func() {
			BeforeEach(func() {
				dir = writeCredentials(`{"name": "github-http", "types": ["http/file"], "allowedHosts": ["github.com"]}`)
				accountName = "github-http"
				cc, err = NewCredentialsController(dir)
				Expect(err).To(BeNil())
			})

			It("does not add GitHub's archive download host", func() {
				_, err := httpClient.Get("https://codeload.github.com/o/r/tar.gz/master")
				var nae *hostguard.NotAllowedError
				Expect(errors.As(err, &nae)).To(BeTrue())
			})
		})

		When("the account configures no hosts", func() {
			It("refuses every caller-supplied host", func() {
				Expect(err).To(BeNil())
				attacker, requests, _ := newCapturingServer()
				defer attacker.Close()

				_, err := httpClient.Get(attacker.URL + "/hello")
				Expect(err).ToNot(BeNil())
				var nae *hostguard.NotAllowedError
				Expect(errors.As(err, &nae)).To(BeTrue())
				Expect(*requests).To(BeZero())
			})
		})

		When("it succeeds", func() {
			It("succeeds", func() {
				Expect(err).To(BeNil())
				Expect(httpClient).ToNot(BeNil())
			})
		})
	})
})

// newCapturingServer counts requests and records the last Authorization header.
func newCapturingServer(handlers ...http.HandlerFunc) (*httptest.Server, *int, *string) {
	requests, auth := new(int), new(string)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests++
		*auth = r.Header.Get("Authorization")

		for _, h := range handlers {
			h(w, r)
		}
	}))

	return server, requests, auth
}

func writeCredentials(content string) string {
	dir := GinkgoT().TempDir()
	Expect(os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(content), 0o600)).To(Succeed())

	return dir
}
