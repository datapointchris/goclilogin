package goclilogin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
	"golang.org/x/oauth2"
)

// rotatingIDP is an RFC 9700 provider: every refresh consumes the token
// presented and issues a new one, and presenting a consumed token revokes the
// whole grant rather than merely failing. That last part is what turns a race
// between two processes into an interactive login.
type rotatingIDP struct {
	server *httptest.Server

	mu        sync.Mutex
	current   string
	consumed  map[string]bool
	revoked   bool
	refreshes int
	replays   int
	requests  int

	// met closes once meet token requests have arrived. Until then each request
	// waits, so the requests race on the provider rather than on the scheduler.
	meet    int
	arrived int
	met     chan struct{}

	// released, once set, holds every token request until it closes, and
	// firstHeld closes when the first one arrives.
	released  chan struct{}
	firstHeld chan struct{}
}

// holdRequests holds every token request until release, and closes arrived when
// the first one reaches the provider. A test kills a caller while the provider
// holds its refresh, and the provider then carries the refresh out, as a real
// one does for a client that has hung up.
func (r *rotatingIDP) holdRequests(t *testing.T) (arrived <-chan struct{}, release func()) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.released = make(chan struct{})
	r.firstHeld = make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(r.released) }) }
	t.Cleanup(release)
	return r.firstHeld, release
}

func (r *rotatingIDP) awaitRelease() {
	r.mu.Lock()
	released, firstHeld := r.released, r.firstHeld
	if firstHeld != nil {
		close(firstHeld)
		r.firstHeld = nil
	}
	r.mu.Unlock()
	if released != nil {
		<-released
	}
}

func (r *rotatingIDP) tokenRequests() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.requests
}

// holdUntil makes the token endpoint answer nothing until n requests have
// arrived. Without it, one goroutine can finish its refresh and save before
// the others read the store, and they then use its token instead of racing.
func (r *rotatingIDP) holdUntil(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.meet = n
	r.met = make(chan struct{})
}

// wait holds a token request until holdUntil's count has arrived, or for five
// seconds, so a test whose requests never all arrive fails rather than hangs.
func (r *rotatingIDP) wait() {
	r.mu.Lock()
	met := r.met
	if met == nil {
		r.mu.Unlock()
		return
	}
	r.arrived++
	if r.arrived == r.meet {
		close(met)
	}
	r.mu.Unlock()
	select {
	case <-met:
	case <-time.After(5 * time.Second):
	}
}

func newRotatingIDP(t *testing.T, initialRefreshToken string) *rotatingIDP {
	t.Helper()
	idp := &rotatingIDP{current: initialRefreshToken, consumed: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                        idp.server.URL,
			"token_endpoint":                idp.server.URL + "/token",
			"device_authorization_endpoint": idp.server.URL + "/device",
		})
	})
	mux.HandleFunc("/token", idp.token)
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (r *rotatingIDP) token(w http.ResponseWriter, req *http.Request) {
	_ = req.ParseForm()
	presented := req.FormValue("refresh_token")
	r.wait()
	r.awaitRelease()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.requests++
	switch {
	case r.revoked:
		r.deny(w)
		return
	case r.consumed[presented]:
		r.replays++
		r.revoked = true
		r.deny(w)
		return
	case presented != r.current:
		r.deny(w)
		return
	}

	r.refreshes++
	r.consumed[presented] = true
	r.current = fmt.Sprintf("rt-%d", r.refreshes)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  fmt.Sprintf("at-%d", r.refreshes),
		"refresh_token": r.current,
		"token_type":    "bearer",
		"expires_in":    3600,
	})
}

func (r *rotatingIDP) deny(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
}

func (r *rotatingIDP) counts() (refreshes, replays int, revoked bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.refreshes, r.replays, r.revoked
}

func testConfig(t *testing.T, issuer string) Config {
	t.Helper()
	return Config{
		Issuer:         issuer,
		ClientID:       "prod-cli-testhost",
		KeyringService: "prod-cli",
		StateDir:       t.TempDir(),
	}
}

// seedExpiredToken puts an expired access token and a live refresh token in the
// store, which is the state every process starts from once the access token's
// lifetime has passed.
func seedExpiredToken(t *testing.T, store *TokenStore, clientID, refreshToken string) {
	t.Helper()
	_, err := store.Save(clientID, &oauth2.Token{
		AccessToken:  "at-initial",
		RefreshToken: refreshToken,
		TokenType:    "bearer",
		Expiry:       time.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatalf("seed the store: %v", err)
	}
}

// Several processes starting at once is the ordinary case, not an edge one.
// Exactly one may refresh, because a second refresh is a replay that revokes
// the grant.
func TestTokenSource_ConcurrentProcessesRefreshOnce(t *testing.T) {
	idp := newRotatingIDP(t, "rt-initial")
	cfg := testConfig(t, idp.server.URL)
	store := NewTestTokenStore(cfg)
	seedExpiredToken(t, store, cfg.ClientID, "rt-initial")

	const processes = 8
	var wg sync.WaitGroup
	errs := make([]error, processes)
	tokens := make([]string, processes)
	for i := range processes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each goroutine builds its own token source from the shared store,
			// which is what a separate process does.
			source, err := TokenSource(context.Background(), cfg, store)
			if err != nil {
				errs[i] = err
				return
			}
			tok, err := source.Token()
			if err != nil {
				errs[i] = err
				return
			}
			tokens[i] = tok.AccessToken
		}()
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("process %d failed: %v", i, err)
		}
	}
	refreshes, replays, revoked := idp.counts()
	if refreshes != 1 {
		t.Errorf("refreshes = %d, want exactly 1 across %d processes", refreshes, processes)
	}
	if replays != 0 {
		t.Errorf("replays = %d, want 0 — a replay is what revokes the grant", replays)
	}
	if revoked {
		t.Error("the grant was revoked, which costs the user an interactive login")
	}
	for i, at := range tokens {
		if at != "at-1" {
			t.Errorf("process %d used access token %q, want the single refreshed one", i, at)
		}
	}
}

// The refreshed token has to reach the keychain, or the next process starts
// from the token this one consumed and replays it.
//
// A consumer's test may call keyring.MockInit and use NewTokenStore. That
// mock lives in the test binary alone, so the refresh has to stay there too. A
// refresh process would read the machine's real keychain and find no login.
func TestTokenSource_PersistsTheRefreshedToken(t *testing.T) {
	stores := map[string]func(Config) *TokenStore{
		"memory store": NewTestTokenStore,
		"go-keyring's mock behind NewTokenStore": func(cfg Config) *TokenStore {
			keyring.MockInit()
			return NewTokenStore(cfg)
		},
	}
	for name, newStore := range stores {
		t.Run(name, func(t *testing.T) {
			idp := newRotatingIDP(t, "rt-initial")
			cfg := testConfig(t, idp.server.URL)
			store := newStore(cfg)
			seedExpiredToken(t, store, cfg.ClientID, "rt-initial")

			source, err := TokenSource(context.Background(), cfg, store)
			if err != nil {
				t.Fatalf("TokenSource: %v", err)
			}
			if _, err := source.Token(); err != nil {
				t.Fatalf("Token: %v", err)
			}

			stored, _, err := store.Load(cfg.ClientID)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if stored.AccessToken != "at-1" {
				t.Errorf("stored access token = %q, want at-1", stored.AccessToken)
			}
			if stored.RefreshToken != "rt-1" {
				t.Errorf("stored refresh token = %q, want the rotated rt-1", stored.RefreshToken)
			}
		})
	}
}

// The refresh token held in memory may be the one another process consumed, and
// only the store can say. Presenting it anyway risks the grant, and after a
// logout it would store a new token on a machine meant to have forgotten it.
func TestTokenSource_DoesNotRefreshWhenTheStoreHandsBackNoToken(t *testing.T) {
	locked := exitErrorWithCode(t, errSecInteractionNotAllowed)
	tests := []struct {
		name    string
		change  func(store *TokenStore, clientID string) error
		wantErr error
	}{
		{
			name: "the keychain locked after the source was built",
			change: func(store *TokenStore, _ string) error {
				store.backend, store.goos = failingKeyring{err: locked}, "darwin"
				return nil
			},
			wantErr: ErrKeyringRefused,
		},
		{name: "the user logged out", change: (*TokenStore).Delete, wantErr: ErrNotLoggedIn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := newRotatingIDP(t, "rt-initial")
			cfg := testConfig(t, idp.server.URL)
			store := NewTestTokenStore(cfg)
			seedExpiredToken(t, store, cfg.ClientID, "rt-initial")
			source, err := TokenSource(context.Background(), cfg, store)
			if err != nil {
				t.Fatalf("TokenSource: %v", err)
			}
			if err := tt.change(store, cfg.ClientID); err != nil {
				t.Fatal(err)
			}

			if _, err := source.Token(); !errors.Is(err, tt.wantErr) {
				t.Errorf("Token error = %v, want %v", err, tt.wantErr)
			}
			if refreshes, _, _ := idp.counts(); refreshes != 0 {
				t.Errorf("refreshes = %d, want 0", refreshes)
			}
		})
	}
}

// A token that has not expired is used as it is, with no call to the issuer.
// Refreshing early spends a rotation for nothing, and an issuer that is down
// would fail a command that needed nothing from it.
func TestTokenSource_DoesNotRefreshALiveToken(t *testing.T) {
	idp := newRotatingIDP(t, "rt-initial")
	cfg := testConfig(t, idp.server.URL)
	store := NewTestTokenStore(cfg)
	if _, err := store.Save(cfg.ClientID, &oauth2.Token{
		AccessToken:  "at-live",
		RefreshToken: "rt-initial",
		TokenType:    "bearer",
		Expiry:       time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed the store: %v", err)
	}
	idp.server.Close()

	source, err := TokenSource(context.Background(), cfg, store)
	if err != nil {
		t.Fatalf("TokenSource: %v", err)
	}
	tok, err := source.Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok.AccessToken != "at-live" {
		t.Errorf("access token = %q, want the stored live one", tok.AccessToken)
	}
}

func TestTokenSource_NotLoggedInWhenTheStoreIsEmpty(t *testing.T) {
	idp := newRotatingIDP(t, "rt-initial")
	cfg := testConfig(t, idp.server.URL)
	store := NewTestTokenStore(cfg)

	_, err := TokenSource(context.Background(), cfg, store)
	if !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("err = %v, want ErrNotLoggedIn", err)
	}
}

// A grant the provider has revoked surfaces as an oauth2.RetrieveError, which
// is what a command turns into a login hint. The refused refresh token is sent
// once: every later command answers the same refusal without asking, and a
// login's new token is used as usual. The file store's refresh runs in a process
// of its own, so its refusal reaches the caller rebuilt.
func TestTokenSource_ARevokedGrantIsAskedForOnce(t *testing.T) {
	stores := map[string]func(Config) *TokenStore{
		"refreshed in the caller":           NewTestTokenStore,
		"refreshed in a process of its own": newFileOnlyTokenStore,
	}
	for name, newStore := range stores {
		t.Run(name, func(t *testing.T) {
			idp := newRotatingIDP(t, "rt-initial")
			cfg := testConfig(t, idp.server.URL)
			store := newStore(cfg)
			seedExpiredToken(t, store, cfg.ClientID, "rt-stale")

			for attempt := range 3 {
				source, err := TokenSource(context.Background(), cfg, store)
				if err != nil {
					t.Fatalf("TokenSource: %v", err)
				}
				_, err = source.Token()
				if !IsSessionRejected(err) {
					t.Fatalf("attempt %d: IsSessionRejected was false for: %v", attempt, err)
				}
				var retrieveErr *oauth2.RetrieveError
				if attempt == 0 && !errors.As(err, &retrieveErr) {
					t.Fatalf("error was not an *oauth2.RetrieveError: %v", err)
				}
			}
			if requests := idp.tokenRequests(); requests != 1 {
				t.Errorf("token requests = %d, want 1: a refused refresh token is not sent again", requests)
			}

			seedExpiredToken(t, store, cfg.ClientID, "rt-initial")
			source, err := TokenSource(context.Background(), cfg, store)
			if err != nil {
				t.Fatalf("TokenSource after the login: %v", err)
			}
			if tok, err := source.Token(); err != nil || tok.AccessToken != "at-1" {
				t.Errorf("after a login, Token = %v, %v; want at-1", tok, err)
			}
		})
	}
}

// testCallerEnv makes the test binary a caller that refreshes once and exits,
// so a test can kill it partway through, as a hook runner's deadline kills a
// CLI.
const testCallerEnv = "GOCLILOGIN_TEST_CALLER"

type testCaller struct {
	Config    Config `json:"config"`
	InProcess bool   `json:"in_process"`
}

func TestMain(m *testing.M) {
	if raw := os.Getenv(testCallerEnv); raw != "" {
		os.Exit(runTestCaller(raw))
	}
	os.Exit(m.Run())
}

func runTestCaller(raw string) int {
	var caller testCaller
	if err := json.Unmarshal([]byte(raw), &caller); err != nil {
		return 2
	}
	source, err := TokenSource(context.Background(), caller.Config, newFileOnlyTokenStore(caller.Config))
	if err != nil {
		return 1
	}
	if caller.InProcess {
		source.(*lockingTokenSource).inRefreshProcess = false
	}
	if _, err := source.Token(); err != nil {
		return 1
	}
	return 0
}

func startTestCaller(t *testing.T, cfg Config, inProcess bool) *exec.Cmd {
	t.Helper()
	raw, err := json.Marshal(testCaller{Config: cfg, InProcess: inProcess})
	if err != nil {
		t.Fatal(err)
	}
	caller := exec.CommandContext(t.Context(), os.Args[0])
	caller.Env = append(os.Environ(), testCallerEnv+"="+string(raw))
	if err := caller.Start(); err != nil {
		t.Fatalf("start the caller: %v", err)
	}
	return caller
}

// A caller killed while the provider holds its refresh must leave the rotated
// token stored. The provider still carries that refresh out, so the store would
// otherwise keep the consumed token, and the next command would replay it and
// lose the grant. The caller that refreshes in its own process is the control:
// killing it has to cost the grant, or the other case proves nothing.
func TestTokenSource_ACallerKilledMidRefreshLeavesTheRotatedTokenStored(t *testing.T) {
	if !refreshProcessSupported {
		t.Skip("this platform refreshes in the caller's process")
	}
	tests := []struct {
		name        string
		inProcess   bool
		wantRevoked bool
	}{
		{name: "refreshed in a process of its own"},
		{name: "refreshed in the killed caller", inProcess: true, wantRevoked: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := newRotatingIDP(t, "rt-initial")
			arrived, release := idp.holdRequests(t)
			cfg := testConfig(t, idp.server.URL)
			store := newFileOnlyTokenStore(cfg)
			seedExpiredToken(t, store, cfg.ClientID, "rt-initial")

			caller := startTestCaller(t, cfg, tt.inProcess)
			select {
			case <-arrived:
			case <-time.After(10 * time.Second):
				_ = caller.Process.Kill()
				t.Fatal("the caller's refresh never reached the provider")
			}
			_ = caller.Process.Kill()
			_ = caller.Wait()
			release()
			deadline := time.Now().Add(10 * time.Second)
			for refreshes, _, _ := idp.counts(); refreshes == 0; refreshes, _, _ = idp.counts() {
				if time.Now().After(deadline) {
					t.Fatal("the provider never carried out the held refresh")
				}
				time.Sleep(10 * time.Millisecond)
			}

			next, err := TokenSource(context.Background(), cfg, store)
			if err != nil {
				t.Fatalf("TokenSource for the next command: %v", err)
			}
			tok, err := next.Token()
			_, replays, revoked := idp.counts()
			if revoked != tt.wantRevoked {
				t.Fatalf("revoked = %v with %d replays, want %v", revoked, replays, tt.wantRevoked)
			}
			if tt.wantRevoked {
				return
			}
			if err != nil || tok.AccessToken != "at-1" {
				t.Errorf("the next command got %v, %v; want the rotated at-1", tok, err)
			}
		})
	}
}

// unlockedTokenSource is TokenSource with the lock deliberately absent, which
// is the "no state directory" degradation lockRefresh documents.
func unlockedTokenSource(t *testing.T, cfg Config, store *TokenStore) oauth2.TokenSource {
	t.Helper()
	tok, _, err := store.Load(cfg.ClientID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	meta, err := discover(context.Background(), cfg.Issuer, tokenEndpoint)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	return &lockingTokenSource{
		ctx:      context.Background(),
		cfg:      cfg,
		oauthCfg: oauthConfig(cfg, meta),
		store:    store,
		lockDir:  "",
		tok:      tok,
	}
}

// The lock is the whole reason this package exists rather than a bare
// ReuseTokenSource, so its absence has to be observable. Without it the same
// processes replay a consumed token and the provider revokes the grant — which
// is the failure TestTokenSource_ConcurrentProcessesRefreshOnce asserts
// against. If this test ever stops failing to revoke, that one has stopped
// proving anything.
//
// The provider holds every refresh until all of them have arrived. No token is
// saved before then, so every process presents the same refresh token, and the
// replay does not depend on how the scheduler happened to order them.
func TestTokenSource_WithoutTheLockTheGrantIsRevoked(t *testing.T) {
	const processes = 8
	idp := newRotatingIDP(t, "rt-initial")
	idp.holdUntil(processes)
	cfg := testConfig(t, idp.server.URL)
	store := NewTestTokenStore(cfg)
	seedExpiredToken(t, store, cfg.ClientID, "rt-initial")

	var wg sync.WaitGroup
	sources := make([]oauth2.TokenSource, processes)
	for i := range processes {
		sources[i] = unlockedTokenSource(t, cfg, store)
	}
	for i := range processes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = sources[i].Token()
		}()
	}
	wg.Wait()

	_, replays, revoked := idp.counts()
	if replays == 0 || !revoked {
		t.Errorf("replays = %d, revoked = %v — expected an unlocked race to replay and revoke; "+
			"if this no longer happens the locked test proves nothing", replays, revoked)
	}
}
