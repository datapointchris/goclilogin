package goclilogin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/oauth2"
)

// A refresh runs in a process of its own, started from the CLI's own binary,
// because a caller can die at any moment: a hook runner's deadline, a subprocess
// timeout or a closed terminal kills it. A refresh killed after its request was
// sent is still carried out by the provider. The provider rotates the refresh
// token and answers a process that is gone. The store keeps the consumed token,
// the next command presents it, and the provider revokes the grant.
//
// So the caller starts its binary as the detach process. The detach process
// starts the refresh process in a new session and exits at once. The system
// then reparents the refresh process, which leads a process group of its own.
// Neither a signal to the caller's group nor a walk of the caller's process tree
// reaches it. It ignores the signals that terminals and supervisors send. It
// takes the refresh lock, refreshes, saves, writes its answer, and exits. A
// caller killed meanwhile loses only the answer. The next command waits on the
// lock and then reads the saved token.
//
// init serves both roles, so every binary linking this package serves them with
// no change to its main. A process takes neither role unless this package set
// refreshProcessRoleEnv when it started that process.
const (
	refreshProcessRoleEnv    = "GOCLILOGIN_REFRESH_PROCESS"
	refreshProcessRequestEnv = "GOCLILOGIN_REFRESH_REQUEST"

	roleDetach  = "detach"
	roleRefresh = "refresh"
)

// answerFD holds the pipe for the refresh process's answer. It is the first of
// exec.Cmd's ExtraFiles, and the detach process passes it on unchanged.
const answerFD = 3

func init() {
	switch os.Getenv(refreshProcessRoleEnv) {
	case roleDetach:
		os.Exit(startRefreshProcess())
	case roleRefresh:
		os.Exit(serveRefresh())
	}
}

// refreshRequest is what the refresh process needs to build the caller's store.
type refreshRequest struct {
	Issuer         string       `json:"issuer"`
	ClientID       string       `json:"client_id"`
	KeyringService string       `json:"keyring_service"`
	Scopes         []string     `json:"scopes,omitempty"`
	StateDir       string       `json:"state_dir"`
	Store          storeSharing `json:"store"`
}

// refreshAnswer is what the refresh process writes. A token without a failure
// was refreshed and saved. A token with one was refreshed and not saved.
type refreshAnswer struct {
	Token   *storedToken    `json:"token,omitempty"`
	Failure *refreshFailure `json:"failure,omitempty"`
}

// refreshFailure carries an error across the process boundary with each fact
// that callers test. The rebuilt error then answers errors.Is, errors.As,
// IsSessionRejected and ClassifySession as the original did.
type refreshFailure struct {
	Message        string             `json:"message"`
	NotStarted     bool               `json:"not_started,omitempty"`
	NotLoggedIn    bool               `json:"not_logged_in,omitempty"`
	KeyringRefused bool               `json:"keyring_refused,omitempty"`
	ProviderAnswer *providerAnswer    `json:"provider_answer,omitempty"`
	Unanswered     *unansweredRequest `json:"unanswered,omitempty"`
	RefusedEarlier *recordedRefusal   `json:"refused_earlier,omitempty"`
}

// providerAnswer is an *oauth2.RetrieveError: a token endpoint's non-2xx answer,
// or its OAuth error code.
type providerAnswer struct {
	Status           int    `json:"status"`
	Body             []byte `json:"body,omitempty"`
	ErrorCode        string `json:"error_code,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorURI         string `json:"error_uri,omitempty"`
}

// unansweredRequest is a *url.Error: a request that got no answer.
type unansweredRequest struct {
	Op      string `json:"op"`
	URL     string `json:"url"`
	Reason  string `json:"reason"`
	Timeout bool   `json:"timeout,omitempty"`
}

// refreshInOwnProcess runs the refresh in a process of its own and returns what
// it answered. started is false where no request can have reached the provider,
// because the refresh process never started, and the caller then refreshes in
// its own process.
//
// A caller whose ctx ends stops waiting and leaves the refresh process to finish.
func refreshInOwnProcess(ctx context.Context, cfg Config, store *TokenStore) (tok *oauth2.Token, started bool, err error) {
	exe, err := ownExecutable()
	if err != nil {
		return nil, false, nil
	}
	request, err := json.Marshal(refreshRequest{
		Issuer:         cfg.Issuer,
		ClientID:       cfg.ClientID,
		KeyringService: cfg.KeyringService,
		Scopes:         cfg.Scopes,
		StateDir:       cfg.stateDir(),
		Store:          store.sharedBy,
	})
	if err != nil {
		return nil, false, nil
	}
	answerReader, answerWriter, err := os.Pipe()
	if err != nil {
		return nil, false, nil
	}
	// The caller's ctx ending must not end the refresh it started.
	detach := exec.CommandContext(context.WithoutCancel(ctx), exe)
	detach.Env = append(environmentWithoutRefreshRoles(),
		refreshProcessRoleEnv+"="+roleDetach,
		refreshProcessRequestEnv+"="+string(request))
	detach.ExtraFiles = []*os.File{answerWriter}
	startErr := detach.Start()
	_ = answerWriter.Close()
	if startErr != nil {
		_ = answerReader.Close()
		return nil, false, nil
	}

	// The pipe reaches its end once the detach process and the refresh process
	// have both closed it, which the refresh process does as it exits.
	read := make(chan []byte, 1)
	go func() {
		defer func() { _ = answerReader.Close() }()
		data, _ := io.ReadAll(answerReader)
		_ = detach.Wait()
		read <- data
	}()
	var data []byte
	select {
	case <-ctx.Done():
		return nil, true, ctx.Err()
	case data = <-read:
	}

	var answer refreshAnswer
	if len(data) == 0 || json.Unmarshal(data, &answer) != nil {
		return nil, true, errors.New("the refresh process ended without an answer")
	}
	if answer.Failure != nil && answer.Failure.NotStarted {
		return nil, false, nil
	}
	if answer.Token != nil {
		tok = answer.Token.toOAuth2()
	}
	if answer.Failure != nil {
		return tok, true, answer.Failure.rebuild()
	}
	return tok, true, nil
}

// environmentWithoutRefreshRoles is this process's environment with neither of
// the refresh process's variables, so each child names its own role.
func environmentWithoutRefreshRoles() []string {
	var kept []string
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, refreshProcessRoleEnv+"=") || strings.HasPrefix(entry, refreshProcessRequestEnv+"=") {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

// startRefreshProcess is the detach process. It starts the refresh process in a
// new session and exits without waiting, so the refresh process is reparented
// away from the caller's tree.
func startRefreshProcess() int {
	answer := os.NewFile(answerFD, "refresh answer")
	exe, err := ownExecutable()
	if err == nil {
		refresh := exec.CommandContext(context.Background(), exe)
		refresh.Env = append(environmentWithoutRefreshRoles(),
			refreshProcessRoleEnv+"="+roleRefresh,
			refreshProcessRequestEnv+"="+os.Getenv(refreshProcessRequestEnv))
		refresh.ExtraFiles = []*os.File{answer}
		refresh.SysProcAttr = newSessionAttributes()
		err = refresh.Start()
	}
	if err != nil {
		writeAnswer(answer, nil, &refreshFailure{Message: fmt.Sprintf("start the refresh process: %v", err), NotStarted: true})
		return 1
	}
	return 0
}

// serveRefresh is the refresh process.
func serveRefresh() int {
	ignoreTerminationSignals()
	answer := os.NewFile(answerFD, "refresh answer")
	var request refreshRequest
	if err := json.Unmarshal([]byte(os.Getenv(refreshProcessRequestEnv)), &request); err != nil {
		writeAnswer(answer, nil, &refreshFailure{Message: fmt.Sprintf("read the refresh request: %v", err), NotStarted: true})
		return 1
	}
	cfg := Config{
		Issuer:         request.Issuer,
		ClientID:       request.ClientID,
		KeyringService: request.KeyringService,
		Scopes:         request.Scopes,
		StateDir:       request.StateDir,
	}
	store, err := newSharedTokenStore(cfg, request.Store)
	if err != nil {
		writeAnswer(answer, nil, &refreshFailure{Message: err.Error(), NotStarted: true})
		return 1
	}
	ctx, _ := withClient(context.Background())
	var oauthCfg *oauth2.Config
	tok, err := refreshStoredToken(ctx, cfg, store, cfg.stateDir(), &oauthCfg)
	var failure *refreshFailure
	if err != nil {
		failure = describeFailure(err)
	}
	writeAnswer(answer, tok, failure)
	if err != nil {
		return 1
	}
	return 0
}

func writeAnswer(to *os.File, tok *oauth2.Token, failure *refreshFailure) {
	answer := refreshAnswer{Failure: failure}
	if tok != nil {
		stored := fromOAuth2(tok)
		answer.Token = &stored
	}
	data, err := json.Marshal(answer)
	if err != nil {
		return
	}
	_, _ = to.Write(data)
	_ = to.Close()
}

// describeFailure records each fact about err that callers test.
func describeFailure(err error) *refreshFailure {
	failure := &refreshFailure{
		Message:        err.Error(),
		NotLoggedIn:    errors.Is(err, ErrNotLoggedIn),
		KeyringRefused: errors.Is(err, ErrKeyringRefused),
	}
	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) {
		answer := &providerAnswer{
			Body:             retrieveErr.Body,
			ErrorCode:        retrieveErr.ErrorCode,
			ErrorDescription: retrieveErr.ErrorDescription,
			ErrorURI:         retrieveErr.ErrorURI,
		}
		if retrieveErr.Response != nil {
			answer.Status = retrieveErr.Response.StatusCode
		}
		failure.ProviderAnswer = answer
	}
	var transportErr *url.Error
	if errors.As(err, &transportErr) {
		failure.Unanswered = &unansweredRequest{
			Op:      transportErr.Op,
			URL:     transportErr.URL,
			Reason:  transportErr.Err.Error(),
			Timeout: transportErr.Timeout(),
		}
	}
	var earlier *refusedEarlier
	if errors.As(err, &earlier) {
		failure.RefusedEarlier = &earlier.refusal
	}
	return failure
}

// refreshProcessError is the refresh process's failure, rebuilt in the caller.
type refreshProcessError struct {
	failure *refreshFailure
	wrapped []error
}

func (f *refreshFailure) rebuild() error {
	rebuilt := &refreshProcessError{failure: f}
	if a := f.ProviderAnswer; a != nil {
		rebuilt.wrapped = append(rebuilt.wrapped, &oauth2.RetrieveError{
			Response:         &http.Response{StatusCode: a.Status, Status: fmt.Sprintf("%d %s", a.Status, http.StatusText(a.Status))},
			Body:             a.Body,
			ErrorCode:        a.ErrorCode,
			ErrorDescription: a.ErrorDescription,
			ErrorURI:         a.ErrorURI,
		})
	}
	if u := f.Unanswered; u != nil {
		rebuilt.wrapped = append(rebuilt.wrapped, &url.Error{Op: u.Op, URL: u.URL, Err: unansweredReason{text: u.Reason, timeout: u.Timeout}})
	}
	if f.RefusedEarlier != nil {
		rebuilt.wrapped = append(rebuilt.wrapped, &refusedEarlier{refusal: *f.RefusedEarlier})
	}
	return rebuilt
}

func (e *refreshProcessError) Error() string   { return e.failure.Message }
func (e *refreshProcessError) Unwrap() []error { return e.wrapped }

func (e *refreshProcessError) Is(target error) bool {
	return (target == ErrNotLoggedIn && e.failure.NotLoggedIn) ||
		(target == ErrKeyringRefused && e.failure.KeyringRefused)
}

// unansweredReason is the reason a request got no answer. It reports a timeout
// as the original did, so a caller that retries on one still does.
type unansweredReason struct {
	text    string
	timeout bool
}

func (r unansweredReason) Error() string   { return r.text }
func (r unansweredReason) Timeout() bool   { return r.timeout }
func (r unansweredReason) Temporary() bool { return r.timeout }
