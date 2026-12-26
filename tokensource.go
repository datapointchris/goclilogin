package goclilogin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"golang.org/x/oauth2"
)

// lockingTokenSource refreshes at most one token at a time per machine and
// writes the result back to the keychain, so a refresh performed by one process
// is the one every other process goes on to use.
//
// The reason this is not a plain oauth2.ReuseTokenSource is in the package
// documentation: a provider that rotates refresh tokens revokes the whole grant
// when a consumed one is replayed, so an unserialized refresh across processes
// costs an interactive login.
type lockingTokenSource struct {
	ctx context.Context
	cfg Config

	// oauthCfg is built from the issuer's discovery document on the first
	// refresh, so a live token costs no call to the issuer.
	oauthCfg *oauth2.Config
	store    *TokenStore
	lockDir  string

	// inRefreshProcess sends each refresh to a process of its own, so a caller
	// killed partway through cannot strand a rotated token.
	// It is false where refreshProcessReaches says another process cannot reach
	// the store, or where the platform cannot start a process that outlives its
	// caller.
	inRefreshProcess bool

	// mu serializes the goroutines inside one process; the file lock serializes
	// the processes. Both carry real traffic — a command that fetches several
	// resources concurrently shares one token source across its goroutines.
	mu  sync.Mutex
	tok *oauth2.Token
}

func (l *lockingTokenSource) Token() (*oauth2.Token, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.tok.Valid() {
		return l.tok, nil
	}

	var refreshed *oauth2.Token
	var err error
	started := false
	if l.inRefreshProcess {
		refreshed, started, err = refreshInOwnProcess(l.ctx, l.cfg, l.store)
	}
	if !started {
		refreshed, err = refreshStoredToken(l.ctx, l.cfg, l.store, l.lockDir, &l.oauthCfg)
	}
	if refreshed != nil {
		l.tok = refreshed
	}
	return refreshed, err
}

// refreshStoredToken refreshes the token the store holds for cfg.ClientID, under
// the machine-wide lock in lockDir.
//
// Whoever held the lock may have refreshed while this process waited for it.
// Their token is then the live one, and refreshing again would present the token
// their rotation already consumed. So the token presented is always the one read
// from the store after the lock is taken, and a store that hands back no token
// ends the refresh: a failed read leaves that question open, and an empty store
// means the user logged out.
//
// A refresh token the issuer refused earlier is not presented again. The issuer
// would refuse it again, and every refusal lands in its logs as an error.
func refreshStoredToken(ctx context.Context, cfg Config, store *TokenStore, lockDir string, oauthCfg **oauth2.Config) (*oauth2.Token, error) {
	release := lockRefresh(lockDir, cfg.ClientID)
	defer release()

	stored, _, err := store.Load(cfg.ClientID)
	if err != nil {
		return nil, err
	}
	if stored.Valid() {
		return stored, nil
	}
	refusals := refusalRecord{dir: lockDir, clientID: cfg.ClientID}
	if err := refusals.check(stored); err != nil {
		return nil, err
	}

	if *oauthCfg == nil {
		meta, err := discover(ctx, cfg.Issuer, tokenEndpoint)
		if err != nil {
			return nil, err
		}
		*oauthCfg = oauthConfig(cfg, meta)
	}
	refreshed, err := (*oauthCfg).TokenSource(ctx, stored).Token()
	if err != nil {
		refusals.record(stored, err)
		return nil, err
	}
	if _, err := store.Save(cfg.ClientID, refreshed); err != nil {
		return refreshed, fmt.Errorf("persist refreshed token: %w", err)
	}
	return refreshed, nil
}

// TokenSource returns an auto-refreshing, keychain-persisting token source for
// the logged-in client, or ErrNotLoggedIn if there is no stored token. It
// makes no request: the issuer's discovery document is read on the first
// refresh, so a command holding a live token works while the issuer is
// unreachable.
//
// Wrap it with oauth2.NewClient to get an *http.Client that injects and renews
// the bearer token on every request, so resource code never handles tokens.
//
// Where the store is the OS keychain or the fallback file, each refresh runs in
// a process of its own, in a session of its own. The package documentation
// says why.
func TokenSource(ctx context.Context, cfg Config, store *TokenStore) (oauth2.TokenSource, error) {
	tok, _, err := store.Load(cfg.ClientID)
	if err != nil {
		return nil, err
	}
	ctx, _ = withClient(ctx)
	return &lockingTokenSource{
		ctx:              ctx,
		cfg:              cfg,
		store:            store,
		lockDir:          cfg.stateDir(),
		inRefreshProcess: refreshProcessSupported && refreshProcessReaches(store.sharedBy),
		tok:              tok,
	}, nil
}

// refreshProcessReaches reports whether a refresh process reads the same tokens
// as this process from a store shared this way.
//
// In a test binary the keyring may be go-keyring's in-memory mock, which
// keyring.MockInit installs and no other process sees. A refresh process there
// would read the machine's real keychain instead. Holding a real login under the
// test's client, it would refresh that login against the test's provider. So in
// a test binary only the file store reaches a refresh process.
func refreshProcessReaches(kind storeSharing) bool {
	switch kind {
	case storeInFile:
		return true
	case storeInKeyring:
		return !testing.Testing()
	case storeInMemory:
		return false
	}
	return false
}

// SessionState is what asking the provider for a usable token established.
type SessionState string

const (
	// SessionLive means a usable access token was obtained.
	SessionLive SessionState = "live"

	// SessionRejected means the provider stated that it refuses to issue a
	// token. For a device-grant session that is a refused refresh, which only
	// an interactive login fixes. For a client-credentials client the provider
	// refused the client itself, and the secret or the client's registration
	// needs fixing.
	SessionRejected SessionState = "rejected"

	// SessionUnverified means no refusal was stated. The provider could not be
	// reached, a proxy in front of it answered instead, or it answered with a
	// 5xx or a 429. That proves nothing about the grant either way.
	SessionUnverified SessionState = "unverified"
)

// VerifySession obtains a token the way a resource call does and reports which
// state the session is in, along with whatever token it ended up holding.
//
// This is the only thing that separates a soft expiry from a revoked grant. A
// stored token says what the machine holds, not what the provider will honor,
// and a status command that reads only the local expiry will call a dead grant
// healthy.
//
// A live access token answers with no call to the issuer, so it is SessionLive
// even while the issuer is unreachable. An expired one performs the refresh the
// next call would have performed anyway, and an unreachable issuer then makes it
// SessionUnverified.
//
// Nothing stored is SessionUnverified as well, because the return carries no
// error to tell it apart. A status command calls TokenStore.Load first and
// branches on ErrNotLoggedIn.
func VerifySession(ctx context.Context, cfg Config, store *TokenStore) (SessionState, *oauth2.Token) {
	source, err := TokenSource(ctx, cfg, store)
	if err != nil {
		return SessionUnverified, nil
	}
	return ClassifySession(source.Token())
}

// ClassifySession reads the outcome of asking for a token. A refusal the
// provider states is SessionRejected. Every other error is SessionUnverified,
// because no answer about the grant came back.
func ClassifySession(token *oauth2.Token, err error) (SessionState, *oauth2.Token) {
	if err == nil {
		return SessionLive, token
	}
	if IsSessionRejected(err) {
		return SessionRejected, nil
	}
	return SessionUnverified, nil
}

// IsSessionRejected reports whether err, anywhere in its chain, is the provider
// stating that it refuses to issue a token. x/oauth2 returns a RetrieveError
// for every non-2xx answer, so the type alone proves nothing. A refusal is an
// OAuth error code on any answer but a 5xx, and on no answer that
// providerAsksToWait reads as asking the client to wait. A 5xx says the server
// failed, and a 429 or temporarily_unavailable says it is shedding load. Each
// is about the moment rather than the grant. A proxy's 502 page carries no
// code at all.
//
// A code on a 200 counts too: x/oauth2 accepts one there, and some providers
// send it.
//
// A refresh happens inside the transport of whichever request triggered it, so
// a refusal reaches a command as that request's error. That error carries a URL
// and a raw OAuth description, and names nothing the user can do. Callers use
// this to tell the user what fixes it: a new login for a device-grant session,
// or the secret or the client's registration for a client-credentials one.
//
// A refresh token the issuer refused earlier is not presented again, and the
// error saying so is a refusal too, because the issuer stated it.
func IsSessionRejected(err error) bool {
	var earlier *refusedEarlier
	if errors.As(err, &earlier) {
		return true
	}
	var retrieveErr *oauth2.RetrieveError
	if !errors.As(err, &retrieveErr) || retrieveErr.ErrorCode == "" || retrieveErr.Response == nil {
		return false
	}
	status := retrieveErr.Response.StatusCode
	return status < http.StatusInternalServerError && !providerAsksToWait(status, retrieveErr.ErrorCode)
}
