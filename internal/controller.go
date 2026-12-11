package internal

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"k8s.io/client-go/rest"

	arcade "github.com/homedepot/arcade/pkg"
	"github.com/homedepot/go-clouddriver/internal/artifact"
	"github.com/homedepot/go-clouddriver/internal/fiat"
	"github.com/homedepot/go-clouddriver/internal/front50"
	"github.com/homedepot/go-clouddriver/internal/hostguard"
	"github.com/homedepot/go-clouddriver/internal/kubernetes"
	"github.com/homedepot/go-clouddriver/internal/sql"
	clouddriver "github.com/homedepot/go-clouddriver/pkg"
)

const (
	DefaultChanSize           = 10
	DefaultListTimeoutSeconds = 10
)

// Controller holds all non request-scoped objects.
type Controller struct {
	ArcadeClient                  arcade.Client
	ArtifactCredentialsController artifact.CredentialsController
	FiatClient                    fiat.Client
	Front50Client                 front50.Client
	KubernetesController          kubernetes.Controller
	SQLClient                     sql.Client
	// KubernetesProviderAllowlist lists the API server hosts that providers
	// may point at. Provider hosts outside it never receive credentials.
	KubernetesProviderAllowlist *hostguard.Allowlist
}

// ValidateKubernetesProviderHost returns the provider's API server URL, or an
// error unless it is an https URL whose host is in the operator-configured
// provider allowlist. Hosts without a scheme are treated as https.
func (cc *Controller) ValidateKubernetesProviderHost(host string) (*url.URL, error) {
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}

	u, err := url.Parse(host)
	if err != nil {
		return nil, errors.New("invalid kubernetes provider host")
	}

	if u.Scheme != "https" {
		return nil, fmt.Errorf("kubernetes provider host must use https, not %q", u.Scheme)
	}

	return u, cc.KubernetesProviderAllowlist.CheckURL(u)
}

// KubernetesRestConfig validates the provider's host against the provider
// allowlist and only then fetches a token from arcade and builds a
// rest.Config. Every request made with the config, including redirects, is
// refused unless it targets the provider's own host and port.
func (cc *Controller) KubernetesRestConfig(provider kubernetes.Provider,
	timeout time.Duration) (*rest.Config, error) {
	u, err := cc.ValidateKubernetesProviderHost(provider.Host)
	if err != nil {
		return nil, fmt.Errorf("internal: refusing kubernetes provider %s: %w", provider.Name, err)
	}

	// Pin requests, including redirects, to the provider's own host and port
	// so its token never reaches another allowed host or listener.
	port := u.Port()
	if port == "" {
		port = "443"
	}

	pinned, err := hostguard.New(net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, fmt.Errorf("internal: refusing kubernetes provider %s: %w", provider.Name, err)
	}

	pinned.HTTPSOnly = true

	// Decode the provider's CA data.
	cd, err := base64.StdEncoding.DecodeString(provider.CAData)
	if err != nil {
		return nil, fmt.Errorf("internal: error decoding provider CA data: %v", err)
	}

	// Grab the auth token from arcade.
	token, err := cc.ArcadeClient.Token(provider.TokenProvider)
	if err != nil {
		return nil, fmt.Errorf("internal: error getting token from arcade for provider %s: %v",
			provider.TokenProvider, err)
	}

	config := &rest.Config{
		Host:        u.String(),
		BearerToken: token,
		TLSClientConfig: rest.TLSClientConfig{
			CAData: cd,
		},
		WrapTransport: pinned.Wrap,
	}

	if timeout > 0 {
		config.Timeout = timeout
	}

	return config, nil
}

// KubernetesProvider returns a kubernetes provider instance
// for a given account name. It instantiates a kubernetes
// Client and Clientset and attaches these instances to the provider.
func (cc *Controller) KubernetesProvider(account string) (*kubernetes.Provider, error) {
	return cc.KubernetesProviderWithTimeout(account, 0)
}

// KubernetesProviderWithTimeout returns a kubernetes provider,
// defining its client and clientset timeouts to be the timeout
// passed in. If no timeout is passed this field is not set.
func (cc *Controller) KubernetesProviderWithTimeout(account string,
	timeout time.Duration) (*kubernetes.Provider, error) {
	// Get the provider info for the account.
	provider, err := cc.SQLClient.GetKubernetesProvider(account)
	if err != nil {
		return nil, fmt.Errorf("internal: error getting kubernetes provider %s: %v", account, err)
	}

	config, err := cc.KubernetesRestConfig(provider, timeout)
	if err != nil {
		return nil, err
	}

	client, err := cc.KubernetesController.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("internal: error creating new kubernetes client: %v", err)
	}

	clientset, err := cc.KubernetesController.NewClientset(config)
	if err != nil {
		return nil, fmt.Errorf("internal: error creating new kubernetes clientset: %v", err)
	}

	provider.WithClient(client)
	provider.WithClientset(clientset)

	return &provider, nil
}

// KubernetesProvidersForAccountsWithTimeout returns a all kubernetes providers for a given list of accounts,
// defining their client and clientset's timeouts to be the timeout passed in.
// If no timeout is passed this field is not set.
func (cc *Controller) KubernetesProvidersForAccountsWithTimeout(accounts []string,
	timeout time.Duration) ([]*kubernetes.Provider, error) {
	ps := []*kubernetes.Provider{}
	m := map[string]bool{}

	// Make a map of accounts, so accounts lookup is O(1).
	for _, account := range accounts {
		m[account] = true
	}

	// Get the provider info for the account.
	providers, err := cc.SQLClient.ListKubernetesProviders()
	if err != nil {
		return nil, fmt.Errorf("internal: error listing kubernetes providers: %v", err)
	}

	for _, provider := range providers {
		provider := provider
		if !m[provider.Name] {
			continue
		}

		config, err := cc.KubernetesRestConfig(provider, timeout)
		if err != nil {
			clouddriver.Log(err)

			continue
		}

		client, err := cc.KubernetesController.NewClient(config)
		if err != nil {
			clouddriver.Log(fmt.Errorf("internal: error creating new kubernetes client: %v", err))

			continue
		}

		clientset, err := cc.KubernetesController.NewClientset(config)
		if err != nil {
			clouddriver.Log(fmt.Errorf("internal: error creating new kubernetes clientset: %v", err))

			continue
		}

		provider.WithClient(client)
		provider.WithClientset(clientset)

		ps = append(ps, &provider)
	}

	return ps, nil
}

// AllKubernetesProvidersWithTimeout returns a all kubernetes providers,
// defining their client and clientset's timeouts to be the timeout
// passed in. If no timeout is passed this field is not set.
func (cc *Controller) AllKubernetesProvidersWithTimeout(timeout time.Duration) ([]*kubernetes.Provider, error) {
	ps := []*kubernetes.Provider{}
	// Get the provider info for the account.
	providers, err := cc.SQLClient.ListKubernetesProviders()
	if err != nil {
		return nil, fmt.Errorf("internal: error listing kubernetes providers: %v", err)
	}

	for _, provider := range providers {
		provider := provider

		config, err := cc.KubernetesRestConfig(provider, timeout)
		if err != nil {
			clouddriver.Log(err)

			continue
		}

		client, err := cc.KubernetesController.NewClient(config)
		if err != nil {
			clouddriver.Log(fmt.Errorf("internal: error creating new kubernetes client: %v", err))

			continue
		}

		clientset, err := cc.KubernetesController.NewClientset(config)
		if err != nil {
			clouddriver.Log(fmt.Errorf("internal: error creating new kubernetes clientset: %v", err))

			continue
		}

		provider.WithClient(client)
		provider.WithClientset(clientset)

		ps = append(ps, &provider)
	}

	return ps, nil
}
