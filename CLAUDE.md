# goclilogin — Claude Code instructions

A public Go library, not a CLI. There is no `main` package and nothing to
install; it ships as git tags. Its consumers are product CLIs, each the
command-line client of one web API, kept in a `cli/` module beside that API.

Written to be used by strangers. Treat the exported API, the README and the
godoc as the product — a change that suits the internal consumers is not
automatically right.

## Layout

| Path | Holds |
| --- | --- |
| `doc.go` | Package doc: why the device grant, why refresh is serialized |
| `config.go` | `Config`, `DefaultScopes`, `ClientID`, `StateDir` |
| `deployment.go` | The config file: `LoadDeployment` and `DeploymentForLogin` with RFC 9728 discovery, each with a `…From` taking the path, `Save`, `WriteDeployment`, `TokenCommand` |
| `login.go` | Discovery, the device grant, `DevicePrompt`, `WriteInstructions` |
| `openbrowser.go` | `OpenBrowser`, the launcher with its output on the null device |
| `terminaltext.go` | `onTerminalLine`, which every value printed to a terminal goes through |
| `store.go` | `TokenStore` over both backends, `Backend`, `ErrNotLoggedIn` |
| `keyringerr.go` | `ErrKeyringRefused` and the diagnosis of a keyring that failed |
| `filestore.go` | The mode-600 fallback for hosts with no keyring |
| `memorykeyring.go` | The in-memory backend behind `NewTestTokenStore` |
| `lock.go` | The machine-wide refresh lock |
| `tokensource.go` | `TokenSource`, `VerifySession`, `IsSessionRejected`, and the locked refresh both paths share |
| `refreshprocess.go` | The refresh process: the `init` serving its two roles, its request and answer, and its error rebuilt in the caller |
| `refreshprocess_unix.go`, `refreshprocess_other.go` | The new session, the ignored signals and the binary's path on Unix, and the refresh kept in the caller elsewhere |
| `refusalrecord.go` | The record of each `invalid_grant` refusal, so the refused token is never sent again |
| `clientcredentials.go` | `ServiceClient` and `ClientCredentialsTokenSource`, for a CLI run by a service |
| `commandtoken.go` | `CommandTokenSource` and `TokenCommandError`, for a CLI handed its tokens by a command |

## Constraints that must not regress

- **The refresh holds a machine-wide lock and re-reads the store after taking
  it.** Both halves are load-bearing. The lock alone still lets a waiter replay
  its own stale token once it gets in, and the re-read alone races. This is the
  entire reason the library exists rather than a bare `oauth2.ReuseTokenSource`.
  When the re-read hands back no token, `Token` returns `Load`'s error, because
  refreshing with the token in memory could replay a consumed one or undo a
  logout.
- **`TestTokenSource_WithoutTheLockTheGrantIsRevoked` must keep passing**, and
  it passes by asserting the grant *is* revoked when the lock is absent. It is
  the control for `TestTokenSource_ConcurrentProcessesRefreshOnce`. If the
  unlocked path stops revoking, the locked test has stopped proving anything and
  both need rethinking rather than deleting.
- **Every lock failure degrades to an unlocked refresh, never to an error.**
  Blocking forever on a wedged holder is a worse failure than the race being
  prevented: the race costs one login, the block costs the CLI. `lockWait`
  bounds it, and outlasts a healthy holder's slowest refresh: two
  `requestTimeout`s and a keychain write. With a shorter wait, a waiter
  refreshes beside a busy holder from the same token. The provider then revokes
  the grant.
- **The refresh process finishes every refresh, whatever happens to its
  caller.** The provider carries out a killed caller's refresh anyway. Only a
  process that outlives the caller can save the answer. The refresh process
  starts through a detach process, in a new session, and ignores termination
  signals. `refreshInOwnProcess` must never kill it when the caller's context
  ends. `TestTokenSource_ACallerKilledMidRefreshLeavesTheRotatedTokenStored`
  must keep passing. Its in-caller control must keep revoking, for the same
  reason as the lock test's control.
- **The caller rebuilds the refresh process's error with every fact callers
  test.** `errors.Is` on `ErrNotLoggedIn` and `ErrKeyringRefused`, `errors.As`
  on `*oauth2.RetrieveError` and `*url.Error`, and `IsSessionRejected` answer as
  they would in-process. Products turn those facts into a login hint and an exit
  status. So when the pipe drops a fact, the user is told something else.
- **In a test binary, only the file store reaches a refresh process.** When a
  consumer's test calls go-keyring's `MockInit`, only the test binary sees that
  mock. A refresh process would read the real keychain, and could refresh a
  real login against the test's provider. `refreshProcessReaches` holds the
  rule, and the mock case of `TestTokenSource_PersistsTheRefreshedToken` fails
  without it.
- **Only `invalid_grant` is recorded as a refusal.** It alone says that the
  grant is gone. A record of any other code would refuse a token that might
  work again without a login.
- **The keyring downgrade stays visible.** `Save` returns the `Backend` it used,
  `Load` reports where the token came from, and `Delete` clears both stores.
  There is not always a keyring, so a fallback is needed, and a token that lands
  in plaintext without the user being told is a secret stored where nobody chose
  to put it. Never let `Save` swallow a fallback to plaintext, and never let
  `Delete` stop at the first store that answers: a file token written before
  that host had a keyring would outlive the logout meant to remove it.
- **The fallback is for a host that may have no keyring, not for a keyring that
  refused.** `Save` returns an error where `diag.Cause.keyringPresent()`, because
  a locked keychain is a condition of the session while a file token outlives it
  — `Load` prefers the keyring only while the keyring holds something, so the
  plaintext copy goes on being used after the lock is gone. `keyringUnattributed`
  is the only cause that reaches the file, and a Secret Service error stays
  unattributed on purpose: refusing there would strand the hosts the fallback was
  built for.
- **A keyring that fails is not a keyring with no entry.** `Load` carries the
  provider's own error through only in the first case. Its error always matches
  `ErrNotLoggedIn`, and matches `ErrKeyringRefused` too where the host has that
  keyring. Reporting a locked keychain as `ErrNotLoggedIn` alone sends the user
  to re-authenticate against a store that was never the problem. `Delete` returns the diagnosis where a keyring the
  host has refused, because the token is still in it after the file is cleared.
- **Every HTTP request this package sends goes through `withClient`, and
  `requestTimeout` bounds each one, with no exception.** Code that sends a
  request takes its client from `withClient`, or passes x/oauth2 the context
  that `withClient` returned. It never uses `http.DefaultClient`, `http.Get` or
  a client of its own. Where a caller set its own `oauth2.HTTPClient`,
  `withClient` uses a shallow copy that has `requestTimeout` as its timeout,
  unless the caller's timeout is shorter. The caller's client is never
  modified. An unbounded request lets a provider that never answers hold the
  command for good. It also lets a refresh outlast `lockWait`.
- **`SessionUnverified` is never folded into the other two.** An unreachable
  provider proves nothing about the grant, and reporting it as live or rejected
  is the defect `VerifySession` was written to fix. x/oauth2 returns a
  `RetrieveError` for every non-2xx answer, a proxy's 502 page included.
  `IsSessionRejected` therefore needs an OAuth error code on a status below
  500, and no answer that asks the client to wait. `providerAsksToWait` owns
  that last test: a 429, or the code `temporarily_unavailable`. The poll's
  back-off asks the same function. Matching the type alone sends someone to log
  in again, or to rotate a secret, during an outage.
- **`ClientCredentialsTokenSource` persists nothing and reads no environment.**
  Its tokens live in process memory and are requested again once expired, so a
  service's token never outlives the run that fetched it. The secret is an
  argument and never a config key, because the config file is not a secret
  store.
- **A CLI's deployment is one file, and only login writes it.**
  `LoadDeployment` reads `--api` and `$XDG_CONFIG_HOME/<product>/config.toml`
  and nothing else. `LoadDeploymentFrom` and `DeploymentForLoginFrom` take the
  file's path from the caller instead, so a product whose own variable names
  the file resolves that variable itself. This package reads no such variable
  and holds no compiled-in address. A second source is a second place a value
  can come from unseen, and one read for every product is a variable no
  product chose.
  `DeploymentForLogin` fills only what the file lacks and refuses a typed value
  that differs from it. `Save` adds missing keys at the top and never rewrites
  one, because a config manager may render the file and stays its authority.
- **A token goes only to an API that names its issuer.** An `--api` differing
  from the file's must list the file's issuer in its RFC 9728 metadata, or
  `LoadDeployment` refuses before any request carries a token. The flag stays
  usable for a development API trusting the same login server.
- **Login never writes through a symlinked config file or product directory.**
  A link means a config manager owns the file, and its source may be shared by
  every machine. A client id written there becomes every machine's, which ends
  one client per machine. `symlinkOnPath` checks those two paths and no other.
  It does not detect a link higher in the path, such as `$XDG_CONFIG_HOME`
  itself. `DeploymentForLogin` refuses the link before the grant whenever
  `Save` would write, and the refusal offers `api` and `issuer` as lines for
  the source but never `client_id`.
- **A login waiting for approval outlives a rate limit.** x/oauth2's poll
  returns on every answer but `authorization_pending` and `slow_down`, so
  `pollForApproval` polls through a client that turns a 429 or
  `temporarily_unavailable` into `slow_down`. Without it, a rate limit on the
  token endpoint ends a login the user is still approving.
- **Presentation stays with the caller.** `Login` takes a `func(DevicePrompt)`;
  it never writes to a stream itself. `WriteInstructions` and `OpenBrowser` are
  offered, not imposed.
- **`OpenBrowser` hands the launcher an opened `os.DevNull`, never
  `io.Discard`.** `os/exec` gives a writer that is not a file a pipe, and `Wait`
  holds it until the browser `xdg-open` started cold exits. The opener then
  blocks, and `Login` does not poll while the screen says it is waiting.
  `TestOpenBrowser_ReturnsBeforeTheBrowserItStartedExits` fails at its guard
  with `io.Discard` in place.
- **No cobra, and no CLI framework, in this module.** The consumers' auth
  commands have diverged and are deliberately not shared yet — see below. If a
  `cobracmd/` is ever added, cobra stays confined to it, so a consumer importing
  only the core never has cobra in its tree.
- **No state directory means the store refuses rather than improvising.** There
  is then no private place for a secret, and dropping one into a shared temp
  directory is worse than failing.
- **Each dependency earns its place**: `x/oauth2` for the protocol,
  `go-keyring` for the OS keychain, `gofrs/flock` for cross-platform locking,
  `BurntSushi/toml` for the config file, `pkg/browser` for the platform's
  browser launcher, `gotermboard/terminalcontrol` for stripping escape sequences
  from what is printed, and `goapiauth/clientid`, which imports nothing, for the
  client-id prefix the API's verifier checks. This is the credential path, so
  an addition here is classified by what it can reach, and what was accepted is
  written down, as the six rules after this one do.
- **`go-keyring` reaches the OS credential store, one entry per client id.** It
  is called only through `osKeyring` in `store.go`, under the product's
  `KeyringService`. Each entry holds one stored token as JSON: the access,
  refresh and id tokens. It talks to Keychain through `/usr/bin/security` on
  macOS, to the Secret Service over D-Bus on Linux, and to Credential Manager
  on Windows. On Linux it may start `dbus-launch` when no session bus runs. It
  is the one Go route to all three stores behind one API with no cgo. The
  alternative is the mode-600 file, which is kept only as the fallback for a
  host with no keyring. If it egressed, it would leak that product's refresh
  token. The grant then belongs to whoever holds the token until the provider
  revokes it.
- **`x/oauth2` reaches the issuer's token and device authorization endpoints.**
  Every request it makes goes through the client that `withClient` puts on the
  context, so `requestTimeout` bounds each one. It runs the device grant, the
  refresh and the client-credentials grant. Hand-rolling those would mean
  re-deriving RFC 8628 polling and RFC 6749 error handling on the credential
  path. It is maintained by the Go team and adds no module to `go.mod` beyond
  itself. If it egressed, it would leak each token that passes through it,
  and a service client's secret. That is everything this package holds.
- **`gofrs/flock` reaches one file, `<client id>.refresh.lock`, in the state
  directory.** It takes an advisory lock on that file and writes nothing in
  it. It is what makes the refresh lock work on Windows as well as on Unix. It
  holds no token and no secret. A defect in it lets two refreshes race, which
  costs one login, as the lock rule above says.
- **`pkg/browser` reaches only the URL handed to `OpenURL`.** It runs
  `xdg-open`, `x-www-browser` or `www-browser`, `open` on macOS, or
  `ShellExecute` on Windows, with that URL as the one argument. It has no
  network code, and its one dependency is `golang.org/x/sys`, already in the
  tree. The URL it holds is the verification page, never a token.
- **`BurntSushi/toml` reaches only the bytes handed to `toml.Decode` and
  `toml.Marshal`.** It has no network code and no dependencies of its own. It
  gives a correct parser for a file people edit by hand, where a hand-rolled
  subset would reject valid TOML such as a literal string. If it egressed, it
  would leak the whole config file: the API and issuer addresses, the client id,
  the `token_command` arguments, and any key the product keeps there. This
  package writes no token or secret into that file.
- **`gotermboard/terminalcontrol` reaches only the string handed to `Strip`.** It
  imports only the standard library. No other package of that module may be
  imported here, because the rest draws a terminal UI and brings its libraries
  along. Finding where each kind of escape sequence ends is easy to get wrong, so
  it is not written again here. If it egressed, it would leak what the user
  already sees on screen: the user code, the URLs, the client id, the
  `token_command` arguments and the config file's path. It never sees a token.
- **Text that a server wrote is printed through `onTerminalLine`, or quoted with
  `%q` in an error.** An escape sequence in it could set the clipboard or hide a
  line, and a newline could fake one. The stripping happens where the text is
  printed. `DevicePrompt`, `Setting` and `MetadataStatusError` hold the value as
  it was sent.
- **Linux, macOS and Windows all build.** `gofrs/flock` is what buys Windows;
  a hand-rolled `unix.Flock` would not. Check with `GOOS=windows go build ./...`
  before claiming otherwise.

## Why the command layer is not in here

The consumers' `internal/cli/auth.go` files have diverged. Sharing them would
mean a `cobracmd` that every consumer overrides, which is worse than a small
copy in each.

The core was extracted because it was measured as identical: three of the four
`internal/auth` packages were 447 lines differing only in one constant, the
import path, and where the comments wrap. That measurement is the bar for
extracting anything else from the consumers — take it when the code is the same,
not when it looks similar.

## What this library deliberately does not do

No ID token verification, no back-channel logout, no DPoP, no mTLS-bound tokens.
The consuming APIs verify tokens server-side against the provider's JWKS, so the
client does not need to.

The trigger to revisit is a requirement for one of those, at which point
[zitadel/oidc](https://github.com/zitadel/oidc) — OpenID Foundation certified,
RFC 8628 on the relying-party side — becomes worth the migration. It has no
token persistence and no cross-process safety, so it would replace `login.go`
and leave everything else standing.

## Never write the breaking-change trailer in a commit message

Those two words anywhere in a message cut a major once this repo is past 0.x. On
0.x, `allow-initial-development-versions` cuts them as a minor. From v1 on, a
major on a module path with no `/vN` suffix is an outage rather than a version:
`go install ...@latest` stops seeing the tag, every installed binary is stranded,
and recovery is a reinstall on each machine. The analyzer matches unanchored and
ORs past `.semrelrc`, so nothing switches it off, and a commit that merely
*discusses* the trailer cuts one too — say "that marker" instead.

This repo carries no `.semrelrc`, so no commit subject maps to a major. Reaching 1.0
is dropping `allow-initial-development-versions`, and v1 needs no path suffix. A
deliberate v2 or later needs a `.semrelrc` mapping `chore(release-major)` to a
major, and the same release adds `/v2` to the module path.

Recovery is not a history rewrite. Delete the major's releases and tags, remote
and local. Then tag a baseline on `main` above the offending commit and push it;
without the baseline the commit stays in the analyzed range and the next push
cuts the major again. `go list -m github.com/datapointchris/goclilogin@latest`
must then answer the earlier line's tag.
