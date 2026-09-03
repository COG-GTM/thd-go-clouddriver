package middleware

import (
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

func (cc *Controller) AuthApplication(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		app := c.GetHeader(headerSpinnakerApplication)

		if user == "" || app == "" {
			c.Next()
			return
		}

		authResp, err := cc.FiatClient.Authorize(user)
		if err != nil {
			clouddriver.Error(c, http.StatusUnauthorized, err)
			c.Abort()

			return
		}

		applicationsAuth := authResp.Applications
		for _, auth := range applicationsAuth {
			if auth.Name == app {
				for _, p := range permissions {
					found := find(auth.Authorizations, p)
					if !found {
						clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to application %s - required authorization: %s", app, p))
						c.Abort()

						return
					}
				}
			}
		}

		c.Next()
	}
}

func (cc *Controller) AuthAccount(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		account := c.Param("account")

		if user == "" || account == "" {
			c.Next()
			return
		}

		if !cc.authorizeAccounts(c, user, []string{account}, permissions...) {
			return
		}

		c.Next()
	}
}

// AuthTask verifies the user has the given permissions to the account that
// owns the resources of the task identified by the `id` path param. Lookup
// failures and unknown tasks are passed through so the handler can produce
// its regular error response.
func (cc *Controller) AuthTask(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		id := c.Param("id")

		if user == "" || id == "" {
			c.Next()
			return
		}

		resources, err := cc.SQLClient.ListKubernetesResourcesByTaskID(id)
		if err != nil || len(resources) == 0 {
			c.Next()
			return
		}

		if !cc.authorizeAccounts(c, user, []string{resources[0].AccountName}, permissions...) {
			return
		}

		c.Next()
	}
}

// AuthAccounts restricts the accounts a request may operate on to those the
// user holds the given permissions for. The client-supplied
// X-Spinnaker-Accounts header only narrows the selection; the resulting list
// is stored in the context under core.KeyAuthorizedAccounts.
func (cc *Controller) AuthAccounts(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		if user == "" {
			c.Next()
			return
		}

		authResp, err := cc.FiatClient.Authorize(user)
		if err != nil {
			clouddriver.Error(c, http.StatusUnauthorized, err)
			c.Abort()

			return
		}

		requested := []string{}

		for _, account := range strings.Split(c.GetHeader(headerSpinnakerAccounts), ",") {
			requested = appendAccount(requested, strings.TrimSpace(account))
		}

		authorized := []string{}

		for _, auth := range authResp.Accounts {
			if len(requested) > 0 && !find(requested, auth.Name) {
				continue
			}

			if hasPermissions(auth.Authorizations, permissions...) {
				authorized = appendAccount(authorized, auth.Name)
			}
		}

		c.Set(core.KeyAuthorizedAccounts, authorized)
		c.Next()
	}
}

// authorizeAccounts fails closed: every account must be present in the fiat
// response with all required permissions, otherwise the request is aborted
// with status forbidden.
func (cc *Controller) authorizeAccounts(c *gin.Context, user string, accounts []string, permissions ...string) bool {
	authResp, err := cc.FiatClient.Authorize(user)
	if err != nil {
		clouddriver.Error(c, http.StatusUnauthorized, err)
		c.Abort()

		return false
	}

	for _, account := range accounts {
		for _, p := range permissions {
			permitted := false

			for _, auth := range authResp.Accounts {
				if auth.Name == account {
					permitted = find(auth.Authorizations, p)
					break
				}
			}

			if !permitted {
				clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to account %s - required authorization: %s", account, p))
				c.Abort()

				return false
			}
		}
	}

	return true
}

func hasPermissions(authorizations []string, permissions ...string) bool {
	for _, p := range permissions {
		if !find(authorizations, p) {
			return false
		}
	}

	return true
}

func (cc *Controller) AuthOps(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		if user == "" {
			c.Next()
			return
		}

		// Get account(s) from payload
		ko := kubernetes.Operations{}

		if err := c.ShouldBindBodyWith(&ko, binding.JSON); err != nil {
			clouddriver.Error(c, http.StatusBadRequest, err)
			c.Abort()

			return
		}

		accounts := []string{}

		// Loop through each request in the kubernetes operations and perform
		// each requested action.
		for _, req := range ko {
			if req.DeployManifest != nil {
				accounts = appendAccount(accounts, req.DeployManifest.Account)
			}

			if req.DeleteManifest != nil {
				accounts = appendAccount(accounts, req.DeleteManifest.Account)
			}

			if req.DisableManifest != nil {
				accounts = appendAccount(accounts, req.DisableManifest.Account)
			}

			if req.EnableManifest != nil {
				accounts = appendAccount(accounts, req.EnableManifest.Account)
			}

			if req.ScaleManifest != nil {
				accounts = appendAccount(accounts, req.ScaleManifest.Account)
			}

			if req.CleanupArtifacts != nil {
				accounts = appendAccount(accounts, req.CleanupArtifacts.Account)
			}

			if req.RollingRestartManifest != nil {
				accounts = appendAccount(accounts, req.RollingRestartManifest.Account)
			}

			if req.RunJob != nil {
				accounts = appendAccount(accounts, req.RunJob.Account)
			}

			if req.UndoRolloutManifest != nil {
				accounts = appendAccount(accounts, req.UndoRolloutManifest.Account)
			}

			if req.PatchManifest != nil {
				accounts = appendAccount(accounts, req.PatchManifest.Account)
			}
		}

		if len(accounts) == 0 {
			c.Next()
			return
		}

		// For each account in the request, verify user has required permissions to it.
		if !cc.authorizeAccounts(c, user, accounts, permissions...) {
			return
		}

		c.Next()
	}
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
			c.JSON(http.StatusOK, allApps)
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
