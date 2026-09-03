package core_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	kube "github.com/homedepot/go-clouddriver/internal/api/core/kubernetes"
	"github.com/homedepot/go-clouddriver/internal/fiat"
	"github.com/homedepot/go-clouddriver/internal/kubernetes"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Kubernetes", func() {
	var spinnakerUser string

	Describe("#CreateKubernetesDeployment", func() {
		BeforeEach(func() {
			setup()
			uri = svr.URL + "/kubernetes/ops"
			body.Write([]byte(payloadRequestKubernetesOpsDeployManifest))
			createRequest(http.MethodPost)
			spinnakerUser = "test-user"
			fakeFiatClient.AuthorizeReturns(fiat.Response{
				Name: "test-user",
				Accounts: []fiat.Account{
					{
						Name:           "spin-cluster-account",
						Authorizations: []string{"READ", "WRITE"},
					},
				},
			}, nil)
		})

		AfterEach(func() {
			teardown()
		})

		JustBeforeEach(func() {
			if spinnakerUser != "" {
				req.Header.Set("X-Spinnaker-User", spinnakerUser)
			}
			doRequest()
		})

		When("the X-Spinnaker-User header is missing", func() {
			BeforeEach(func() {
				spinnakerUser = ""
			})

			It("returns status unauthorized", func() {
				Expect(res.StatusCode).To(Equal(http.StatusUnauthorized))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Unauthorized"))
				Expect(ce.Message).To(Equal("missing required header X-Spinnaker-User"))
				Expect(ce.Status).To(Equal(http.StatusUnauthorized))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(fakeSQLClient.GetKubernetesProviderCallCount()).To(BeZero())
			})
		})

		When("the user does not have WRITE permission to the account", func() {
			BeforeEach(func() {
				fakeFiatClient.AuthorizeReturns(fiat.Response{
					Name: "test-user",
					Accounts: []fiat.Account{
						{
							Name:           "spin-cluster-account",
							Authorizations: []string{"READ"},
						},
					},
				}, nil)
			})

			It("returns status forbidden", func() {
				Expect(res.StatusCode).To(Equal(http.StatusForbidden))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Forbidden"))
				Expect(ce.Message).To(Equal("access denied to account spin-cluster-account - required authorization: WRITE"))
				Expect(ce.Status).To(Equal(http.StatusForbidden))
				Expect(fakeSQLClient.GetKubernetesProviderCallCount()).To(BeZero())
			})
		})

		When("the request body is bad data", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte("dasdf[]dsf;;"))
				createRequest(http.MethodPost)
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("invalid character 'd' looking for beginning of value"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("deploying a manifest returns an error", func() {
			BeforeEach(func() {
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("delete manifest returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsDeleteManifest))
				createRequest(http.MethodPost)
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("disable manifest returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsDisableManifest))
				createRequest(http.MethodPost)
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("enable manifest returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsEnableManifest))
				createRequest(http.MethodPost)
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("scaling the manifest returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsScaleManifest))
				createRequest(http.MethodPost)
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("cleaning up artifacts returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsCleanupArtifacts))
				createRequest(http.MethodPost)
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("json: cannot unmarshal string into Go struct field CleanupArtifactsRequest.cleanupArtifacts.manifests of type []map[string]interface {}"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("a rolling restart returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsRollingRestartManifest))
				createRequest(http.MethodPost)
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("a run job returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsRunJob))
				createRequest(http.MethodPost)
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("undo rollout returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsUndoRolloutManifest))
				createRequest(http.MethodPost)
				req.Header.Set("X-Spinnaker-Application", "test-app")
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("patch manifest returns an error", func() {
			BeforeEach(func() {
				body = &bytes.Buffer{}
				body.Write([]byte(payloadRequestKubernetesOpsPatchManifest))
				createRequest(http.MethodPost)
				fakeSQLClient.GetKubernetesProviderReturns(kubernetes.Provider{}, errors.New("error getting kubernetes provider"))
			})

			It("returns an error", func() {
				Expect(res.StatusCode).To(Equal(http.StatusBadRequest))
				ce := getClouddriverError()
				Expect(ce.Error).To(HavePrefix("Bad Request"))
				Expect(ce.Message).To(Equal("internal: error getting kubernetes provider spin-cluster-account: error getting kubernetes provider"))
				Expect(ce.Status).To(Equal(http.StatusBadRequest))
			})
		})

		When("it succeeds", func() {
			It("succeeds", func() {
				Expect(res.StatusCode).To(Equal(http.StatusOK))
				or := kube.OperationsResponse{}
				b, _ := io.ReadAll(res.Body)
				json.Unmarshal(b, &or)
				uuidLen := 36
				Expect(or.ID).To(HaveLen(uuidLen))
				Expect(or.ResourceURI).To(HavePrefix("/task"))
			})
		})
	})
})
