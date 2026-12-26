// Package goclilogin logs a command-line tool into an OIDC provider and keeps
// the resulting session usable across every invocation on the machine.
//
// The OAuth protocol itself is golang.org/x/oauth2's: the device authorization
// grant, the authorization_pending polling with its slow_down backoff, the
// refresh exchange, and the token model all come from there. What this package
// adds is the lifecycle around it — the config file saying where the CLI is
// pointed, provider discovery, persistence in the OS keychain, and a refresh
// that is safe when several processes run at once.
//
// # Where the CLI is pointed
//
// A product's config file, $XDG_CONFIG_HOME/<product>/config.toml, holds the
// API's address, and then either the issuer and client id a login uses or a
// token_command whose output CommandTokenSource hands over as the CLI's tokens.
// A file setting token_command needs nothing else, because that CLI never logs
// in. LoadDeployment reads the file on every command, with an explicit --api
// outranking it, and consults no environment variable and no compiled-in
// address. A product that lets its own variable name the file resolves it, and
// hands the path to LoadDeploymentFrom and DeploymentForLoginFrom. An --api
// that differs from the file's must name the file's issuer in its RFC 9728
// metadata before a token is sent to it. Only a login writes the file:
// DeploymentForLogin fills in what it lacks, taking the issuer from the API's
// RFC 9728 protected-resource metadata, and Deployment.Save adds those keys
// without rewriting any the file already holds.
//
// # Why the device grant
//
// A loopback redirect needs a browser that can reach a listener on the machine
// running the CLI, which is false over SSH. The device grant moves approval to
// any browser on any device and leaves the CLI polling, so logging in on a
// remote box does not mean physically going to it.
//
// # Why refresh is serialized
//
// Providers that follow RFC 9700 rotate the refresh token on every use and
// revoke the whole authorization grant when a consumed one is presented again,
// which they are required to read as a replay they cannot attribute. Two
// processes refreshing from the same stored token therefore cost the user an
// interactive login rather than a retry: one rotates, the other presents the
// token that rotation consumed, and the provider drops the pair.
//
// Several processes running at once is ordinary rather than exceptional — a
// scheduler that shells out to the same CLI for each of its checks produces it
// every run. TokenSource holds a machine-wide lock for the duration of a
// refresh and re-reads the store once it has the lock, so a process that waited
// uses the winner's token instead of replaying its own. A mutex cannot cover
// this, because the contention is between processes.
//
// # Why a refresh runs in a process of its own
//
// A CLI can be killed after it sends a refresh. The provider still rotates the
// token, the rotated one is never saved, and the next command replays the
// consumed one. So on Linux and macOS, TokenSource starts the CLI's own binary,
// which starts the refresh process in a new session and exits. The refresh
// process ignores termination signals, refreshes under the lock, saves, and
// answers the caller through a pipe. This package's init serves that role, so a
// binary needs no change to its main. refreshprocess.go holds the rest.
//
// # Why TokenSource sends a refused refresh token once
//
// After the provider refuses a refresh token with invalid_grant, the refusal is
// recorded beside the lock. Later refreshes of that token answer the recorded
// refusal without a request, and IsSessionRejected reports it. A login stores a
// new token, and the record names only the old one.
//
// # When no person is present
//
// A CLI run unattended, by a scheduler for one, has nobody to approve a device
// login. ClientCredentialsTokenSource authenticates a ServiceClient as itself
// instead. A ServiceClient is a confidential client registered for the service
// alone, so the service holds its own identity rather than a person's. The
// client-credentials grant issues no refresh token, so
// ClientCredentialsTokenSource uses neither the keychain nor the lock.
//
// # Every request is bounded
//
// Each request this package makes gives up after requestTimeout, set in
// login.go. Where the caller's context carries an *http.Client under
// oauth2.HTTPClient, requests go through a copy of it. That copy has
// requestTimeout as its Timeout unless the caller's own timeout is shorter.
// The caller's client is left as it is. A provider that accepts the connection and never answers then fails the
// command rather than holding it, and the failure classifies as
// SessionUnverified. A device login still waits for approval until the device
// code expires or its context ends, because the bound is per request.
package goclilogin
