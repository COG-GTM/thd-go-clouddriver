package middleware

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/homedepot/go-clouddriver/internal/api/core"
	"github.com/homedepot/go-clouddriver/internal/api/core/kubernetes"
	"github.com/homedepot/go-clouddriver/internal/fiat"
	clouddriver "github.com/homedepot/go-clouddriver/pkg"
)

const (
	headerSpinnakerUser        = `X-Spinnaker-User`
	headerSpinnakerApplication = `X-Spinnaker-Application`
	headerSpinnakerAccounts    = `X-Spinnaker-Accounts`
)

var errMissingUser = fmt.Errorf("missing required header %s", headerSpinnakerUser)

// AuthApplication verifies the user holds the given permissions to the
// application named by the `application` path param, falling back to the
// X-Spinnaker-Application header. Requests without a user or application
// are denied.
func (cc *Controller) AuthApplication(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		if user == "" {
			clouddriver.Error(c, http.StatusUnauthorized, errMissingUser)
			c.Abort()

			return
		}

		app := c.Param("application")
		if app == "" {
			app = c.GetHeader(headerSpinnakerApplication)
		}

		if app == "" {
			clouddriver.Error(c, http.StatusForbidden, errors.New("access denied - no application specified"))
			c.Abort()

			return
		}

		authResp, err := cc.FiatClient.Authorize(user)
		if err != nil {
			clouddriver.Error(c, http.StatusUnauthorized, err)
			c.Abort()

			return
		}

		if authResp.Admin {
			c.Next()
			return
		}

		var authorizations []string

		for _, auth := range authResp.Applications {
			if strings.EqualFold(auth.Name, app) {
				authorizations = auth.Authorizations
				break
			}
		}

		for _, p := range permissions {
			if !find(authorizations, p) {
				clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to application %s - required authorization: %s", app, p))
				c.Abort()

				return
			}
		}

		c.Next()
	}
}

// AuthAccount verifies the user holds the given permissions to the account
// named by the `account` path param. Requests without a user or account are
// denied.
func (cc *Controller) AuthAccount(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		if user == "" {
			clouddriver.Error(c, http.StatusUnauthorized, errMissingUser)
			c.Abort()

			return
		}

		cc.authorizeAccounts(c, user, []string{c.Param("account")}, permissions...)
	}
}

// AuthTask verifies the user holds the given permissions to every account
// that owns a resource of the task identified by the `id` path param.
// Unknown tasks and lookup errors are left to the handler, which returns
// no resource data for them.
func (cc *Controller) AuthTask(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		if user == "" {
			clouddriver.Error(c, http.StatusUnauthorized, errMissingUser)
			c.Abort()

			return
		}

		resources, err := cc.SQLClient.ListKubernetesResourcesByTaskID(c.Param("id"))
		if err != nil || len(resources) == 0 {
			c.Next()
			return
		}

		accounts := []string{}
		for _, r := range resources {
			accounts = appendAccount(accounts, r.AccountName)
		}

		cc.authorizeAccounts(c, user, accounts, permissions...)
	}
}

// AuthAccounts limits the accounts a request may read to those the user
// holds the given permissions for. The client-supplied X-Spinnaker-Accounts
// header can only narrow that list, never widen it. The result is stored in
// the context under core.KeyAuthorizedAccounts.
func (cc *Controller) AuthAccounts(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		if user == "" {
			clouddriver.Error(c, http.StatusUnauthorized, errMissingUser)
			c.Abort()

			return
		}

		authResp, err := cc.FiatClient.Authorize(user)
		if err != nil {
			clouddriver.Error(c, http.StatusUnauthorized, err)
			c.Abort()

			return
		}

		authorized := []string{}

		for _, account := range strings.Split(c.GetHeader(headerSpinnakerAccounts), ",") {
			account = strings.TrimSpace(account)
			if account != "" && accountPermitted(authResp, account, permissions...) {
				authorized = appendAccount(authorized, account)
			}
		}

		c.Set(core.KeyAuthorizedAccounts, authorized)
		c.Next()
	}
}

// AuthOps verifies the user holds the given permissions to every account
// targeted by the kubernetes operations in the request body. Requests
// without a user, without any operation or with an operation that names no
// account are denied.
func (cc *Controller) AuthOps(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		if user == "" {
			clouddriver.Error(c, http.StatusUnauthorized, errMissingUser)
			c.Abort()

			return
		}

		// Get account(s) from payload
		ko := kubernetes.Operations{}

		if err := c.ShouldBindBodyWith(&ko, binding.JSON); err != nil {
			clouddriver.Error(c, http.StatusBadRequest, err)
			c.Abort()

			return
		}

		requested := []string{}

		// Collect the account of every requested operation.
		for _, req := range ko {
			if req.DeployManifest != nil {
				requested = append(requested, req.DeployManifest.Account)
			}

			if req.DeleteManifest != nil {
				requested = append(requested, req.DeleteManifest.Account)
			}

			if req.DisableManifest != nil {
				requested = append(requested, req.DisableManifest.Account)
			}

			if req.EnableManifest != nil {
				requested = append(requested, req.EnableManifest.Account)
			}

			if req.ScaleManifest != nil {
				requested = append(requested, req.ScaleManifest.Account)
			}

			if req.CleanupArtifacts != nil {
				requested = append(requested, req.CleanupArtifacts.Account)
			}

			if req.RollingRestartManifest != nil {
				requested = append(requested, req.RollingRestartManifest.Account)
			}

			if req.RunJob != nil {
				requested = append(requested, req.RunJob.Account)
			}

			if req.UndoRolloutManifest != nil {
				requested = append(requested, req.UndoRolloutManifest.Account)
			}

			if req.PatchManifest != nil {
				requested = append(requested, req.PatchManifest.Account)
			}
		}

		accounts := []string{}

		for _, account := range requested {
			if account == "" {
				clouddriver.Error(c, http.StatusForbidden, errors.New("access denied - operation does not specify an account"))
				c.Abort()

				return
			}

			accounts = appendAccount(accounts, account)
		}

		if len(accounts) == 0 {
			clouddriver.Error(c, http.StatusForbidden, errors.New("access denied - no account specified"))
			c.Abort()

			return
		}

		cc.authorizeAccounts(c, user, accounts, permissions...)
	}
}

// authorizeAccounts calls c.Next when the user holds every permission on
// every account, and otherwise aborts the request. It fails closed: an
// empty account, or an account missing from the fiat response, is denied.
func (cc *Controller) authorizeAccounts(c *gin.Context, user string, accounts []string, permissions ...string) {
	authResp, err := cc.FiatClient.Authorize(user)
	if err != nil {
		clouddriver.Error(c, http.StatusUnauthorized, err)
		c.Abort()

		return
	}

	for _, account := range accounts {
		if account == "" {
			clouddriver.Error(c, http.StatusForbidden, errors.New("access denied - no account specified"))
			c.Abort()

			return
		}

		if !accountPermitted(authResp, account, permissions...) {
			clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to account %s - required authorization: %s",
				account, strings.Join(permissions, ",")))
			c.Abort()

			return
		}
	}

	c.Next()
}

// accountPermitted reports whether the fiat response lists the account with
// all of the given permissions, or the user is an admin.
func accountPermitted(authResp fiat.Response, account string, permissions ...string) bool {
	if authResp.Admin {
		return true
	}

	for _, auth := range authResp.Accounts {
		if auth.Name != account {
			continue
		}

		for _, p := range permissions {
			if !find(auth.Authorizations, p) {
				return false
			}
		}

		return true
	}

	return false
}

func (cc *Controller) PostFilterAuthorizedApplications(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()

		if len(c.Errors) > 0 {
			return
		}

		allApps := c.MustGet(core.KeyAllApplications).(core.Applications)
		user := c.GetHeader(headerSpinnakerUser)

		if user == "" {
			clouddriver.Error(c, http.StatusUnauthorized, errMissingUser)
			return
		}

		authResp, err := cc.FiatClient.Authorize(user)
		if err != nil {
			clouddriver.Error(c, http.StatusUnauthorized, err)
			return
		}

		authorizedApps := authResp.Applications
		authorizedAppsMap := map[string]fiat.Application{}

		for _, app := range authorizedApps {
			authorizedAppsMap[strings.ToLower(app.Name)] = app
		}

		filteredApps := FilterAuthorizedApps(authorizedAppsMap, allApps, permissions...)

		c.JSON(http.StatusOK, filteredApps)
	}
}

func find(slice []string, val string) bool {
	for _, item := range slice {
		if item == val {
			return true
		}
	}

	return false
}

func FilterAuthorizedApps(authorizedAppsMap map[string]fiat.Application, allApps core.Applications, permissions ...string) []core.Application {
	filteredApps := []core.Application{}

	for _, app := range allApps {
		if authorizedApp, ok := authorizedAppsMap[strings.ToLower(app.Name)]; ok {
			for _, p := range permissions {
				if ok := find(authorizedApp.Authorizations, p); ok {
					filteredApps = append(filteredApps, app)
				}
			}
		}
	}

	return filteredApps
}

func appendAccount(accounts []string, account string) []string {
	if account != "" && !find(accounts, account) {
		accounts = append(accounts, account)
	}

	return accounts
}
