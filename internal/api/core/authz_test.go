package core_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/homedepot/go-clouddriver/internal/api/core"
	"github.com/homedepot/go-clouddriver/internal/fiat"
)

var _ = Describe("Authorization", func() {
	BeforeEach(func() {
		setup()
	})

	AfterEach(func() {
		teardown()
	})

	sensitiveRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/kubernetes/ops", `[{"deployManifest":{"account":"test-account"}}]`},
		{http.MethodGet, "/manifests/test-account/test-namespace/secret test-secret", ""},
		{http.MethodGet, "/manifests/test-account/test-namespace/test-kind/cluster/test-application/replicaSet test-cluster", ""},
		{http.MethodGet, "/manifests/test-account/test-namespace/test-kind/cluster/test-application/deployment test-deployment/dynamic/newest", ""},
		{http.MethodGet, "/instances/test-account/test-namespace/pod test-pod", ""},
		{http.MethodGet, "/instances/test-account/test-namespace/pod test-pod/console?provider=kubernetes", ""},
		{http.MethodGet, "/credentials/test-account", ""},
		{http.MethodGet, "/task/task-id", ""},
	}

	for _, route := range sensitiveRoutes {
		route := route

		Describe(route.method+" "+route.path, func() {
			BeforeEach(func() {
				uri = svr.URL + route.path
				body = bytes.NewBufferString(route.body)
				createRequest(route.method)
				req.Header.Set("Content-Type", "application/json")
			})

			When("the X-Spinnaker-User header is missing", func() {
				BeforeEach(func() {
					req.Header.Del("X-Spinnaker-User")
					doRequest()
				})

				It("returns status unauthorized", func() {
					Expect(res.StatusCode).To(Equal(http.StatusUnauthorized))
					Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				})
			})

			When("the user is not authorized for the account", func() {
				BeforeEach(func() {
					fakeFiatClient.AuthorizeReturns(fiat.Response{}, nil)
					doRequest()
				})

				It("returns status forbidden", func() {
					Expect(res.StatusCode).To(Equal(http.StatusForbidden))
				})
			})
		})
	}

	Describe("POST /kubernetes/ops", func() {
		BeforeEach(func() {
			uri = svr.URL + "/kubernetes/ops"
		})

		JustBeforeEach(func() {
			createRequest(http.MethodPost)
			req.Header.Set("Content-Type", "application/json")
			doRequest()
		})

		When("the user only has READ on the account", func() {
			BeforeEach(func() {
				body = bytes.NewBufferString(`[{"deleteManifest":{"account":"test-account"}}]`)
				resp := fiat.Response{}
				resp.Accounts = []fiat.Account{{Name: "test-account", Authorizations: []string{"READ"}}}
				fakeFiatClient.AuthorizeReturns(resp, nil)
			})

			It("returns status forbidden", func() {
				Expect(res.StatusCode).To(Equal(http.StatusForbidden))
				Expect(fakeKubeController.NewClientCallCount()).To(BeZero())
			})
		})

		When("an operation names no account", func() {
			BeforeEach(func() {
				body = bytes.NewBufferString(`[{"deleteManifest":{}}]`)
			})

			It("returns status forbidden", func() {
				Expect(res.StatusCode).To(Equal(http.StatusForbidden))
				Expect(fakeKubeController.NewClientCallCount()).To(BeZero())
			})
		})
	})

	Describe("GET /task/:id", func() {
		BeforeEach(func() {
			uri = svr.URL + "/task/task-id"
			createRequest(http.MethodGet)
			// The task's resources belong to test-account-name; the client
			// claims an account the user can read instead.
			req.Header.Set("X-Spinnaker-Accounts", "test-account")
			resp := fiat.Response{}
			resp.Accounts = []fiat.Account{{Name: "test-account", Authorizations: []string{"READ"}}}
			fakeFiatClient.AuthorizeReturns(resp, nil)
			doRequest()
		})

		It("authorizes against the account that owns the task", func() {
			Expect(res.StatusCode).To(Equal(http.StatusForbidden))
			Expect(fakeKubeController.NewClientCallCount()).To(BeZero())
		})
	})

	Describe("GET /search", func() {
		BeforeEach(func() {
			uri = svr.URL + "/search?pageSize=500&q=default&type=pod"
			createRequest(http.MethodGet)
			req.Header.Set("X-Spinnaker-Accounts", "account1")
		})

		When("the X-Spinnaker-User header is missing", func() {
			BeforeEach(func() {
				req.Header.Del("X-Spinnaker-User")
				doRequest()
			})

			It("returns status unauthorized", func() {
				Expect(res.StatusCode).To(Equal(http.StatusUnauthorized))
			})
		})

		When("the user is not authorized for the requested accounts", func() {
			BeforeEach(func() {
				fakeFiatClient.AuthorizeReturns(fiat.Response{}, nil)
				doRequest()
			})

			It("ignores the client-supplied accounts and returns no results", func() {
				Expect(res.StatusCode).To(Equal(http.StatusOK))
				Expect(res.Header.Get("Vary")).To(ContainSubstring("X-Spinnaker-User"))
				b, _ := io.ReadAll(res.Body)
				sr := core.SearchResponse{}
				Expect(json.Unmarshal(b, &sr)).To(Succeed())
				Expect(sr[0].Results).To(BeEmpty())
			})
		})
	})
})
