package goclilogin

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/datapointchris/goapiauth/clientid"
)

// DefaultScopes are what a CLI needs from a standard OIDC provider.
// offline_access yields the refresh token; openid and profile make the access
// token a standard OIDC one.
//
// A provider-specific authorization scope is deliberately absent. Authelia's
// bearer.authz, for one, permits only authorization_code, refresh_token and
// client_credentials alongside it, which rules out the device grant. A caller
// that needs such a scope sets Scopes itself and accepts the consequence.
var DefaultScopes = []string{"openid", "profile", "offline_access"}

// Config is one CLI's view of one deployment. Every field except Scopes and
// StateDir is required; those two have documented defaults. Issuer and
// ClientID come from the product's config file, through LoadDeployment. A
// service with no person present authenticates as a ServiceClient instead.
type Config struct {
	// Issuer is the OIDC provider's base URL. Discovery hangs off it.
	Issuer string

	// ClientID identifies this (product × machine) pair to the provider. One
	// client per machine keeps a token revocable on both axes, and ClientID
	// derives the conventional spelling login writes to a file that has none.
	ClientID string

	// KeyringService namespaces this product's entries in the OS keychain.
	// Tokens are keyed within it by ClientID, so several products and machines
	// sharing a keychain do not collide.
	KeyringService string

	// Scopes requested at login. Empty means DefaultScopes.
	Scopes []string

	// StateDir holds this tool's own mutable state: the refresh lock, and the
	// fallback token file used on hosts with no OS keyring. Empty means
	// StateDir(KeyringService).
	//
	// Where no home directory resolves, the default is empty too. The refresh
	// then runs unlocked, and the fallback token file refuses to save, rather
	// than either one picking a directory other users can write.
	StateDir string
}

// scopes resolves Scopes against its default.
func (c Config) scopes() []string {
	if len(c.Scopes) > 0 {
		return c.Scopes
	}
	return DefaultScopes
}

// stateDir resolves StateDir against its default.
func (c Config) stateDir() string {
	if c.StateDir != "" {
		return c.StateDir
	}
	return StateDir(c.KeyringService)
}

// ClientID spells the conventional per-machine client id for a product:
// product "myapp" on a host reporting "laptop.example.lan" gives
// "myapp-cli-laptop". A machine whose hostname differs from its logical name
// overrides the result rather than relying on it.
//
// A host that reports no hostname gets the bare prefix, "myapp-cli-". An API
// accepts a person's token only from a client id starting with that prefix, so
// the id is still one the API accepts.
func ClientID(product string) string {
	return clientid.PersonPrefix(product) + shortHostname()
}

// shortHostname is the hostname's first label, lowercased, or "" where the OS
// reports none.
func shortHostname() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return ""
	}
	return strings.ToLower(strings.SplitN(host, ".", 2)[0])
}

// StateDir resolves a tool's own XDG state directory — $XDG_STATE_HOME/<name>,
// falling back to ~/.local/state/<name>. State is what the tool writes and the
// user does not. Returns "" when no home directory resolves, which callers read
// as "no state directory available" rather than as an error.
func StateDir(name string) string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, name)
}
