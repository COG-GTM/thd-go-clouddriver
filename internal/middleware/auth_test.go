package middleware_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"

	"github.com/gin-gonic/gin"
	"github.com/homedepot/go-clouddriver/internal"
	"github.com/homedepot/go-clouddriver/internal/api/core"
	"github.com/homedepot/go-clouddriver/internal/fiat"
	"github.com/homedepot/go-clouddriver/internal/fiat/fiatfakes"
	"github.com/homedepot/go-clouddriver/internal/kubernetes"
	"github.com/homedepot/go-clouddriver/internal/middleware"
	"github.com/homedepot/go-clouddriver/internal/sql/sqlfakes"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var (
	c                                                       *gin.Context
	hf                                                      gin.HandlerFunc
	fakeFiatClient                                          *fiatfakes.FakeClient
	fakeSQLClient                                           *sqlfakes.FakeClient
	r                                                       *http.Request
	err                                                     error
	testUser, testApplication, testAccount, authorizeErrMsg string
	allApps, filteredApps                                   core.Applications
	authorizedAppsMap                                       map[string]fiat.Application
	middlewareController                                    *middleware.Controller
)

var _ = Describe("Auth", func() {
	BeforeEach(func() {
		gin.SetMode(gin.ReleaseMode)
		c, _ = gin.CreateTestContext(httptest.NewRecorder())
		fakeFiatClient = &fiatfakes.FakeClient{}
		fakeSQLClient = &sqlfakes.FakeClient{}
		ic := &internal.Controller{
			FiatClient: fakeFiatClient,
			SQLClient:  fakeSQLClient,
		}
		middlewareController = &middleware.Controller{ic}
		r, err = http.NewRequest(http.MethodGet, "", nil)
		Expect(err).To(BeNil())
		c.Request = r
		testUser = "test-user"
		testAccount = "test-account"
		testApplication = "test-application"
		r.Header.Set("X-Spinnaker-User", testUser)
		r.Header.Set("X-Spinnaker-Application", testApplication)
	})

	Describe("#AuthApplication", func() {
		BeforeEach(func() {
			hf = middlewareController.AuthApplication("READ")
		})

		JustBeforeEach(func() {
			hf(c)
		})

		When("user is empty", func() {
			BeforeEach(func() {
				r.Header.Del("X-Spinnaker-User")
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
			})
		})

		When("app is empty", func() {
			BeforeEach(func() {
				r.Header.Del("X-Spinnaker-Application")
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
			})
		})

		When("fiatClient.Authorize returns an error", func() {
			BeforeEach(func() {
				fakeFiatClient.AuthorizeReturns(fiat.Response{}, errors.New("fake error"))
			})

			It("returns status unauthorized", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusUnauthorized))
				Expect(c.Errors[0].Error()).To(Equal("fake error"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the user doesn't have the permission", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeApplication := fiat.Application{
					Name:           testApplication,
					Authorizations: []string{"WRITE"},
				}
				fakeResp.Applications = []fiat.Application{fakeApplication}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status Forbidden", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusForbidden))
				Expect(c.Errors[0].Error()).To(Equal("access denied to application test-application - required authorization: READ"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the user has the permission", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeApplication := fiat.Application{
					Name:           testApplication,
					Authorizations: []string{"READ"},
				}
				fakeResp.Applications = []fiat.Application{fakeApplication}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status Forbidden", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(c.IsAborted()).To(BeFalse())
			})
		})
	})

	Describe("#AuthAccount", func() {
		BeforeEach(func() {
			hf = middlewareController.AuthAccount("READ")
			c.Params = append(c.Params, gin.Param{
				Key:   "account",
				Value: testAccount,
			})
		})

		JustBeforeEach(func() {
			hf(c)
		})

		When("user is empty", func() {
			BeforeEach(func() {
				r.Header.Del("X-Spinnaker-User")
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
			})
		})

		When("account is missing from path params", func() {
			BeforeEach(func() {
				newParams := []gin.Param{}
				for _, p := range c.Params {
					if p.Key != "account" {
						newParams = append(newParams, gin.Param{
							Key:   p.Key,
							Value: p.Value,
						})
					}
				}
				c.Params = newParams
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
			})
		})

		When("fiatClient.Authorize returns an error", func() {
			BeforeEach(func() {
				fakeFiatClient.AuthorizeReturns(fiat.Response{}, errors.New("fake error"))
			})

			It("returns status unauthorized", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusUnauthorized))
				Expect(c.Errors[0].Error()).To(Equal("fake error"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the user doesn't have the permission", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeAccount := fiat.Account{
					Name:           testAccount,
					Authorizations: []string{"WRITE"},
				}
				fakeResp.Accounts = []fiat.Account{fakeAccount}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status Forbidden", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusForbidden))
				Expect(c.Errors[0].Error()).To(Equal("access denied to account test-account - required authorization: READ"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the account is not in the user's authorizations", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeAccount := fiat.Account{
					Name:           "other-account",
					Authorizations: []string{"READ", "WRITE"},
				}
				fakeResp.Accounts = []fiat.Account{fakeAccount}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status Forbidden", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusForbidden))
				Expect(c.Errors[0].Error()).To(Equal("access denied to account test-account - required authorization: READ"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the user has the permission", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeAccount := fiat.Account{
					Name:           testAccount,
					Authorizations: []string{"READ"},
				}
				fakeResp.Accounts = []fiat.Account{fakeAccount}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status OK", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(c.IsAborted()).To(BeFalse())
			})
		})
	})

	Describe("#AuthTask", func() {
		BeforeEach(func() {
			hf = middlewareController.AuthTask("READ")
			c.Params = append(c.Params, gin.Param{
				Key:   "id",
				Value: "test-task-id",
			})
			fakeSQLClient.ListKubernetesResourcesByTaskIDReturns([]kubernetes.Resource{
				{
					TaskID:      "test-task-id",
					AccountName: testAccount,
				},
			}, nil)
		})

		JustBeforeEach(func() {
			hf(c)
		})

		When("user is empty", func() {
			BeforeEach(func() {
				r.Header.Del("X-Spinnaker-User")
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
			})
		})

		When("listing the task resources returns an error", func() {
			BeforeEach(func() {
				fakeSQLClient.ListKubernetesResourcesByTaskIDReturns(nil, errors.New("fake error"))
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
			})
		})

		When("the task has no resources", func() {
			BeforeEach(func() {
				fakeSQLClient.ListKubernetesResourcesByTaskIDReturns([]kubernetes.Resource{}, nil)
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
			})
		})

		When("fiatClient.Authorize returns an error", func() {
			BeforeEach(func() {
				fakeFiatClient.AuthorizeReturns(fiat.Response{}, errors.New("fake error"))
			})

			It("returns status unauthorized", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusUnauthorized))
				Expect(c.Errors[0].Error()).To(Equal("fake error"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the user doesn't have the permission to the task's account", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeResp.Accounts = []fiat.Account{
					{
						Name:           "other-account",
						Authorizations: []string{"READ"},
					},
				}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status Forbidden", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusForbidden))
				Expect(c.Errors[0].Error()).To(Equal("access denied to account test-account - required authorization: READ"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the user has the permission", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeResp.Accounts = []fiat.Account{
					{
						Name:           testAccount,
						Authorizations: []string{"READ"},
					},
				}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status OK", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(c.IsAborted()).To(BeFalse())
			})
		})
	})

	Describe("#AuthAccounts", func() {
		BeforeEach(func() {
			hf = middlewareController.AuthAccounts("READ")
			r.Header.Set("X-Spinnaker-Accounts", "account1,account2,account3")

			fakeResp := fiat.Response{}
			fakeResp.Name = testUser
			fakeResp.Accounts = []fiat.Account{
				{
					Name:           "account1",
					Authorizations: []string{"READ"},
				},
				{
					Name:           "account2",
					Authorizations: []string{"WRITE"},
				},
				{
					Name:           "account4",
					Authorizations: []string{"READ"},
				},
			}
			fakeFiatClient.AuthorizeReturns(fakeResp, nil)
		})

		JustBeforeEach(func() {
			hf(c)
		})

		When("user is empty", func() {
			BeforeEach(func() {
				r.Header.Del("X-Spinnaker-User")
			})

			It("calls c.Next without setting authorized accounts", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
				_, ok := c.Get(core.KeyAuthorizedAccounts)
				Expect(ok).To(BeFalse())
			})
		})

		When("fiatClient.Authorize returns an error", func() {
			BeforeEach(func() {
				fakeFiatClient.AuthorizeReturns(fiat.Response{}, errors.New("fake error"))
			})

			It("returns status unauthorized", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusUnauthorized))
				Expect(c.Errors[0].Error()).To(Equal("fake error"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("accounts are requested", func() {
			It("only keeps the requested accounts the user can read", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(c.IsAborted()).To(BeFalse())
				Expect(c.MustGet(core.KeyAuthorizedAccounts)).To(Equal([]string{"account1"}))
			})
		})

		When("no accounts are requested", func() {
			BeforeEach(func() {
				r.Header.Del("X-Spinnaker-Accounts")
			})

			It("keeps all accounts the user can read", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(c.IsAborted()).To(BeFalse())
				Expect(c.MustGet(core.KeyAuthorizedAccounts)).To(Equal([]string{"account1", "account4"}))
			})
		})
	})

	Describe("#AuthOps", func() {
		BeforeEach(func() {
			c.Request, _ = http.NewRequest(http.MethodPost, "", io.NopCloser(bytes.NewReader([]byte(`[
				{ "cleanupArtifacts": { "account": "test-cleanup-account" } },
				{ "deleteManifest": { "account": "test-delete-account" } },
				{ "deployManifest": { "account": "test-deploy-account" } },
				{ "disableManifest": { "account": "test-disable-account" } },
				{ "enableManifest": { "account": "test-enable-account" } },
				{ "patchManifest": { "metadata": { "account": "test-patch-account" } } },
				{ "rollingRestartManifest": { "account": "test-rolling-restart-account" } },
				{ "runJob": { "account": "test-runjob-account" } },
				{ "scaleManifest": { "account": "test-scale-account" } },
				{ "undoRolloutManifest": { "account": "test-undo-rollout-account" } }
			]`))))
			c.Request.Header.Add("X-Spinnaker-User", testUser)
			hf = middlewareController.AuthOps("READ")
		})

		JustBeforeEach(func() {
			hf(c)
		})

		When("user is empty", func() {
			BeforeEach(func() {
				c.Request.Header.Del("X-Spinnaker-User")
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
				Expect(c.IsAborted()).To(BeFalse())
			})
		})

		When("no accounts found in payload", func() {
			BeforeEach(func() {
				c.Request, _ = http.NewRequest(http.MethodPost, "", io.NopCloser(bytes.NewReader([]byte(`[
					{
						"rollingRestartManifest": {}
					}
				]`))))
				c.Request.Header.Add("X-Spinnaker-User", testUser)
			})

			It("calls c.Next", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(fakeFiatClient.AuthorizeCallCount()).To(BeZero())
			})
		})

		When("fiatClient.Authorize returns an error", func() {
			BeforeEach(func() {
				fakeFiatClient.AuthorizeReturns(fiat.Response{}, errors.New("fake error"))
			})

			It("returns status unauthorized", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusUnauthorized))
				Expect(c.Errors[0].Error()).To(Equal("fake error"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the user doesn't have the permission", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeAccount := fiat.Account{
					Name:           testAccount,
					Authorizations: []string{"WRITE"},
				}
				fakeResp.Accounts = []fiat.Account{fakeAccount}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status Forbidden", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusForbidden))
				Expect(c.Errors[0].Error()).To(Equal("access denied to account test-cleanup-account - required authorization: READ"))
				Expect(c.IsAborted()).To(BeTrue())
			})
		})

		When("the user has the permission", func() {
			BeforeEach(func() {
				fakeResp := fiat.Response{}
				fakeResp.Name = testUser
				fakeResp.Accounts = []fiat.Account{
					{
						Name:           "test-cleanup-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-delete-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-deploy-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-disable-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-enable-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-patch-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-rolling-restart-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-runjob-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-scale-account",
						Authorizations: []string{"READ"},
					},
					{
						Name:           "test-undo-rollout-account",
						Authorizations: []string{"READ"},
					},
				}
				fakeFiatClient.AuthorizeReturns(fakeResp, nil)
			})

			It("returns status OK", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
				Expect(c.IsAborted()).To(BeFalse())
			})
		})
	})

	Describe("#FilterAuthorizedApplications", func() {
		BeforeEach(func() {
			hf = middlewareController.PostFilterAuthorizedApplications("READ")
			allApps = append(allApps, core.Application{
				Name: "test-app1",
			})
			c.Set(core.KeyAllApplications, allApps)
		})

		JustBeforeEach(func() {
			hf(c)
		})

		AfterEach(func() {
			c.Abort()
		})

		When("there is an error attached to the context", func() {
			BeforeEach(func() {
				c.Errors = append(c.Errors, c.Error(errors.New("fake error")))
			})

			It("returns", func() {

			})

		})

		When("user is missing from header", func() {
			BeforeEach(func() {
				r.Header.Del("X-Spinnaker-User")
			})

			It("returns the list of all apps without filtering", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusOK))
			})
		})

		When("fiat returns an error", func() {
			BeforeEach(func() {
				fakeApplication := fiat.Application{
					Name:           testApplication,
					Authorizations: []string{"WRITE"},
				}
				fakeResp := fiat.Response{}
				fakeResp.Name = testApplication
				fakeResp.Applications = []fiat.Application{fakeApplication}
				authorizeErrMsg = "user authorization error: 401"
				fakeFiatClient.AuthorizeReturns(fiat.Response{}, errors.New(authorizeErrMsg))
			})

			It("returns an error", func() {
				Expect(c.Writer.Status()).To(Equal(http.StatusUnauthorized))
				Expect(c.Errors[0].Error()).To(Equal(authorizeErrMsg))
			})
		})
	})

	Describe("#FilterAuthorizedApps", func() {
		BeforeEach(func() {
			allApps = []core.Application{}
			authorizedAppsMap = make(map[string]fiat.Application)
		})

		When("allApps is empty", func() {
			BeforeEach(func() {
				allApps = []core.Application{}
				filteredApps = middleware.FilterAuthorizedApps(authorizedAppsMap, allApps, "READ")
			})

			It("returns an empty list", func() {
				Expect(len(filteredApps)).To(BeZero())
			})
		})

		When("authorizedAppsMap is empty", func() {
			BeforeEach(func() {
				allApps = append(allApps, core.Application{
					Name: "app1",
				})
				allApps = append(allApps, core.Application{
					Name: "app2",
				})
				filteredApps = middleware.FilterAuthorizedApps(authorizedAppsMap, allApps, "READ")
			})

			It("returns an empty list", func() {
				Expect(len(filteredApps)).To(BeZero())
			})
		})

		When("the user doesn't have the required permission", func() {
			BeforeEach(func() {
				authorizedAppsMap["app1"] = fiat.Application{
					Name:           "app1",
					Authorizations: []string{"READ"},
				}
				allApps = append(allApps, core.Application{
					Name: "app1",
				})
				allApps = append(allApps, core.Application{
					Name: "app2",
				})
				filteredApps = middleware.FilterAuthorizedApps(authorizedAppsMap, allApps, "WRITE")
			})

			It("returns an empty list", func() {
				Expect(len(filteredApps)).To(BeZero())
			})
		})

		When("the user has the required permission", func() {
			BeforeEach(func() {
				authorizedAppsMap = make(map[string]fiat.Application)
				authorizedAppsMap["app1"] = fiat.Application{
					Name:           "app1",
					Authorizations: []string{"READ"},
				}
				allApps = append(allApps, core.Application{
					Name: "app1",
				})
				allApps = append(allApps, core.Application{
					Name: "app2",
				})
				filteredApps = middleware.FilterAuthorizedApps(authorizedAppsMap, allApps, "READ")
			})

			It("returns an empty list", func() {
				Expect(len(filteredApps)).To(Equal(1))
			})
		})
	})
})
