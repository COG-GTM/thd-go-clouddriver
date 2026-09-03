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
)

var errMissingUser = errors.New("missing required header X-Spinnaker-User")

func (cc *Controller) AuthApplication(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		app := c.GetHeader(headerSpinnakerApplication)

		if user == "" {
			clouddriver.Error(c, http.StatusUnauthorized, errMissingUser)
			c.Abort()

			return
		}

		if app == "" {
			app = c.Param("application")
		}

		if app == "" {
			clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied - application not specified"))
			c.Abort()

			return
		}

		authResp, err := cc.FiatClient.Authorize(user)
		if err != nil {
			clouddriver.Error(c, http.StatusUnauthorized, err)
			c.Abort()

			return
		}

		found := false
		for _, auth := range authResp.Applications {
			if auth.Name == app {
				found = true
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

		if !found {
			if len(permissions) > 0 {
				clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to application %s - required authorization: %s", app, permissions[0]))
			} else {
				clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to application %s", app))
			}
			c.Abort()

			return
		}

		c.Next()
	}
}

func (cc *Controller) AuthAccount(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.GetHeader(headerSpinnakerUser)
		account := c.Param("account")

		if user == "" {
			clouddriver.Error(c, http.StatusUnauthorized, errMissingUser)
			c.Abort()

			return
		}

		if account == "" {
			clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied - account not specified"))
			c.Abort()

			return
		}

		authResp, err := cc.FiatClient.Authorize(user)
		if err != nil {
			clouddriver.Error(c, http.StatusUnauthorized, err)
			c.Abort()

			return
		}

		found := false
		for _, auth := range authResp.Accounts {
			if auth.Name == account {
				found = true
				for _, p := range permissions {
					found := find(auth.Authorizations, p)
					if !found {
						clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to account %s - required authorization: %s", account, p))
						c.Abort()

						return
					}
				}
			}
		}

		if !found {
			if len(permissions) > 0 {
				clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to account %s - required authorization: %s", account, permissions[0]))
			} else {
				clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to account %s", account))
			}
			c.Abort()

			return
		}

		c.Next()
	}
}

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

		accounts := []string{}

		// Loop through each request in the kubernetes operations and perform
		// each requested action.
		for i, req := range ko {
			account, recognized := operationAccount(req)
			if !recognized {
				clouddriver.Error(c, http.StatusBadRequest, fmt.Errorf("unrecognized kubernetes operation at index %d", i))
				c.Abort()

				return
			}
			if account == "" {
				clouddriver.Error(c, http.StatusBadRequest, fmt.Errorf("kubernetes operation at index %d is missing an account", i))
				c.Abort()

				return
			}
			accounts = appendAccount(accounts, account)
		}

		if len(accounts) == 0 {
			clouddriver.Error(c, http.StatusBadRequest, errors.New("no kubernetes operations provided"))
			c.Abort()

			return
		}

		authResp, err := cc.FiatClient.Authorize(user)
		if err != nil {
			clouddriver.Error(c, http.StatusUnauthorized, err)
			c.Abort()

			return
		}

		// For each account in the request, verify user have required permissions to it.
		for _, account := range accounts {
			for _, p := range permissions {
				permitted := false
				// See if the account is in the fiat response.
				for _, auth := range authResp.Accounts {
					if auth.Name == account {
						// Check if user has required permission to account.
						permitted = find(auth.Authorizations, p)
						if !permitted {
							clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to account %s - required authorization: %s", account, p))
							c.Abort()

							return
						}
					}
				}
				// User doesn't have any permission to account.
				if !permitted {
					clouddriver.Error(c, http.StatusForbidden, fmt.Errorf("access denied to account %s - required authorization: %s", account, p))
					c.Abort()

					return
				}
			}
		}

		c.Next()
	}
}

func operationAccount(req kubernetes.Operation) (account string, recognized bool) {
	if req.DeployManifest != nil {
		return req.DeployManifest.Account, true
	}
	if req.DeleteManifest != nil {
		return req.DeleteManifest.Account, true
	}
	if req.DisableManifest != nil {
		return req.DisableManifest.Account, true
	}
	if req.EnableManifest != nil {
		return req.EnableManifest.Account, true
	}
	if req.ScaleManifest != nil {
		return req.ScaleManifest.Account, true
	}
	if req.CleanupArtifacts != nil {
		return req.CleanupArtifacts.Account, true
	}
	if req.RollingRestartManifest != nil {
		return req.RollingRestartManifest.Account, true
	}
	if req.RunJob != nil {
		return req.RunJob.Account, true
	}
	if req.UndoRolloutManifest != nil {
		return req.UndoRolloutManifest.Account, true
	}
	if req.PatchManifest != nil {
		return req.PatchManifest.Account, true
	}

	return "", false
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
