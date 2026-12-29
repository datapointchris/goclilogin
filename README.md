# goclilogin

OIDC device-grant login for Go command-line tools. Tokens live in the OS
keychain, and the refresh is serialized across every process on the machine.
The same tools run by a service, with no person to approve a login, use the
client-credentials grant instead.

The OAuth protocol is `golang.org/x/oauth2`'s. The device authorization grant,
the `authorization_pending` polling with its `slow_down` backoff, the refresh
exchange and the token model all come from there. This package adds the
lifecycle around it: the config file saying where the CLI is pointed, provider
discovery, persistence in the OS keychain, and a refresh that survives several
processes running at once. That last one is the reason the package exists.

It is a library with no `main` package.

## Install

```bash
go get github.com/datapointchris/goclilogin@latest   # a tagged module; there is no binary
```

## Starting from scratch

A product CLI called `myapp` wires three commands through the package. A
person runs the first one once. Every other command runs the second. The third
proves the login took.

```go
// `myapp auth login <url>`
deployment, err := goclilogin.DeploymentForLogin(ctx, "myapp", url, clientIDFlag) // fills only what config.toml lacks
goclilogin.WriteDeployment(os.Stderr, deployment) // each value and its source, before the login server hears anything

cfg := goclilogin.Config{
    Issuer:         deployment.Issuer.Value,
    ClientID:       deployment.ClientID.Value,
    KeyringService: "myapp-cli", // namespaces this product's keychain entries
}
store := goclilogin.NewTokenStore(cfg)

ctx, cancel := context.WithTimeout(ctx, 15*time.Minute) // the poll also ends when the device code expires
defer cancel()
token, err := goclilogin.Login(ctx, cfg, func(p goclilogin.DevicePrompt) {
    goclilogin.WriteInstructions(os.Stderr, cfg.ClientID, p) // code and URL on stderr, so stdout stays pipeable
    _ = goclilogin.OpenBrowser(p.BrowserURL())               // optional; failing to open one is normal over SSH
})
backend, err := store.Save(cfg.ClientID, token) // BackendFile means no keyring: tell the user
err = deployment.Save()                        // only after the grant succeeds; adds missing keys, rewrites none

// every later command
deployment, err = goclilogin.LoadDeployment(ctx, "myapp", apiFlag) // the file, with --api outranking it
// ...cfg and store built from deployment as above
source, err := goclilogin.TokenSource(ctx, cfg, store) // ErrNotLoggedIn where nothing is stored
client := oauth2.NewClient(ctx, source)                // injects and renews the bearer token
// requests go to deployment.API.Value

// `myapp auth status`
state, _ := goclilogin.VerifySession(ctx, cfg, store) // SessionLive: the provider still honors the grant
```

The first run needs three things from outside the CLI:

- The provider advertises a `device_authorization_endpoint` in its OIDC
  discovery document. `Login` refuses before asking for a code where it does
  not.
- The client id is registered at the provider as a public client with no
  secret. It goes in the request body.
- The API serves RFC 9728 protected-resource metadata naming its login server.
  A `config.toml` that already sets `issuer` skips this.

When a symlinked config file or product directory still lacks a value,
`DeploymentForLogin` refuses it before the grant starts. `Deployment.Save` waits
for the grant because a login refused for an unregistered client should leave
nothing behind for every later command to read.

## Which function answers which question

| Ask | Function | Reads |
| --- | --- | --- |
| Where is this CLI pointed | `LoadDeployment`, `LoadDeploymentFrom`, `WriteDeployment` | the config file, and an `--api`'s RFC 9728 metadata where it differs from the file's |
| What does a first login fill in | `DeploymentForLogin`, `DeploymentForLoginFrom` | the config file, then the API's RFC 9728 metadata for a missing `issuer` |
| How does a person log in | `Login` | the issuer's OIDC discovery document, then the device grant |
| How does a login open the approval page | `OpenBrowser` | runs the platform's launcher: `xdg-open`, `open`, or the Windows shell |
| Where did the token go | `TokenStore.Save`, `TokenStore.Load` | the OS keychain, then the mode-600 file in `StateDir` |
| How do requests get a token | `TokenSource` | the store; on a refresh, its refresh process reads the refresh lock, the refusal record and the discovery document |
| Does the provider still honor the session | `VerifySession` | the same as `TokenSource` |
| Was this request's error a refused grant | `IsSessionRejected`, `ClassifySession` | the error's chain |
| What status did the API answer its metadata request with | `MetadataStatusError` | the error's chain |
| How does a service with no person authenticate | `ClientCredentialsTokenSource` | the discovery document and the token endpoint |
| How does a CLI use tokens a broker hands it | `CommandTokenSource` | the stdout of `token_command` from the config file |
| How do I test my commands without the keychain | `NewTestTokenStore` | an in-memory map |

Each request any of these makes gives up after `requestTimeout`, set in
`login.go`. Where the context carries an `*http.Client` under
`oauth2.HTTPClient`, requests go through a copy of it. That copy has
`requestTimeout` as its timeout unless the caller's own timeout is shorter.
The caller's client is left as it is. A
provider that accepts the connection and never answers then fails the command
rather than holding it, and `ClassifySession` reads that failure as
`SessionUnverified`. The bound is per request, so a device login still waits
for approval until the device code expires or its context ends.

## `LoadDeployment` — one file says where the CLI is pointed, and only login writes it

A product CLI that logs in needs three values before it can do anything: the
API's address, the login server that issues its tokens, and the client this
machine logs in as. All three live in `$XDG_CONFIG_HOME/<product>/config.toml`,
or `~/.config/<product>/config.toml` where that variable is unset. A file that
sets `token_command` instead needs only `api`, as the `CommandTokenSource`
section below describes:

```toml
api = "https://api.example.com"
issuer = "https://auth.example.com"
client_id = "myapp-cli-laptop"
```

Any other key in that file is the product's own, and this package leaves it
alone.

**A product may name another file.** `LoadDeploymentFrom` and
`DeploymentForLoginFrom` take the path from the caller, and `Save` writes the
`Path` they were given. A product that reads `MYAPP_CONFIG` resolves it itself
and hands the path over, so every reader and the login agree on one file. This
package reads no such variable, because one it read for every product would be
a variable no product chose.

```go
path := os.Getenv("MYAPP_CONFIG")
if path == "" {
    path = goclilogin.ConfigPath("myapp")
}
deployment, err := goclilogin.LoadDeploymentFrom(ctx, "myapp", path, apiFlag)
```

**Every command calls `LoadDeployment`**, or `LoadDeploymentFrom` with the
product's path. An explicit `--api` outranks the file, and that is the whole
precedence. A value the file lacks is `ErrNotConfigured`, naming
`<product> auth login <url>`. The `Deployment` returned beside that error
still carries the path and whatever the file set, so a status command can show
what is missing. An api the user typed, as `--api` or as login's URL, that is
not an http or https URL is refused with an error matching `ErrMistypedAPI`. A
CLI can then exit as it does for any other mistake in the command line. A
malformed api read from the file does not match it. No environment variable
supplies a value, and no address is compiled in. An address compiled into a
binary points every copy of it at one
deployment, a stranger's included. An environment variable is a second place a
value can come from, and a stale export gives no sign it is there.

**An `--api` that differs from the file's is checked, not trusted.** Every
request to it carries a token the file's issuer signed. So its RFC 9728 metadata
must name that issuer among its authorization servers, or the command is refused
before any token is sent. A local development API trusting the same login server
passes. One trusting another login server, or serving no metadata, does not.
An answer other than 200 is a `*MetadataStatusError` carrying the status. So a
caller can retry an API whose proxy answered 503, and stop at one that answered
404.

**None of the three values is derived after login.** Every command reads them
from the file and caches them nowhere else. So what the file says is where the
CLI is pointed, and a status command printing the file has printed the whole
answer. The `--api` check reads metadata only to refuse, and keeps none of it.
`TokenSource` reads the issuer's OIDC discovery document when a refresh needs
the token endpoint. A command holding a live token makes no call to the issuer.

A key set to `""` is an error naming the file. TOML counts it as defined, so a
login filling it in would write a second definition, and no TOML reader accepts
that.

**`DeploymentForLogin` fills in only what the file lacks.**

- `api` is the URL given to login, where the file has none.
- `issuer` comes from the API's [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)
  protected-resource metadata. The well-known suffix
  `/.well-known/oauth-protected-resource` goes between the API's host and its
  path, as RFC 9728 § 3.1 places it. The document must name exactly one
  authorization server. It is refused unless its `resource` is the URL it was
  fetched for (RFC 9728 § 3.3), so a document served at one address cannot send
  a login to a provider describing another.
- `client_id` is `--client-id` where given, otherwise `ClientID(product)`.

A value the user types that differs from the file's is refused, naming the file
to edit. Login never rewrites a value, because the file may be rendered by a
config manager that remains its authority. A file that already holds all three
is used as it is, with no request made.

Each value is a `Setting` carrying its source: the command line, the file, the
discovered metadata, or the hostname. `WriteDeployment` prints each value beside
that source, and the config file's path below them. Print it before `Login`, so
the login server is on screen before anything is sent to it. A status command
prints the same thing.

`Deployment.Save` adds only the keys still missing, at the top of the file, and
keeps everything already there, comments included. It reads the file again
first, so a key written while the login waited for approval is kept rather than
duplicated.

A config file reached through a symlink is refused before the grant, whenever
`Save` would write to it. The same holds for a symlinked product directory.
Login checks only those two paths. It does not detect a link higher in the
path, such as `$XDG_CONFIG_HOME` itself. A link means a config manager owns the file, and its source may be shared by every
machine it manages. A client id written there would become every machine's, so
one revocation would log them all out. The refusal offers `api` and `issuer` as
lines to add to the source. It says the client id belongs wherever the manager
writes each machine's own values.

## `TokenSource` — the refresh is serialized across every process on the machine

Providers following [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)
rotate the refresh token on every use, and revoke the **whole authorization
grant** when a consumed one is presented again. The RFC is explicit that the
server cannot tell an attacker from a racing client, so it revokes and accepts
the cost of one re-login.

Two processes refreshing from the same stored token therefore cost an
interactive login rather than a retry:

```text
  process A ──┐                      A wins:  RT1 → RT2, saved
  process B ──┼── all hold RT1 ────► B, C:    replay RT1
  process C ──┘                               ↓
                                     provider revokes the grant
                                              ↓
                                     RT2 is dead too → log in again
```

Several processes at once is ordinary rather than exceptional. A scheduler that
shells out to the same CLI for each of its checks produces it every run.

`TokenSource` holds an exclusive `flock` for the duration of a refresh and
re-reads the store once it has the lock. A process that waited then uses the
winner's token instead of replaying its own. A mutex cannot cover this, because
the contention is between processes rather than goroutines. The lock is a file
in `StateDir`, held on an open descriptor, so a process that dies releases it.

When the re-read hands back no token, `Token` returns `Load`'s error and does not
refresh. After a failed read, the token in memory may be one that another
process consumed. An empty store means that the user logged out, and a refresh
would undo the logout.

Every lock failure degrades to an unlocked refresh, never to an error. That
covers no state directory, an unwritable one, and a holder still wedged once
`lockWait` in `lock.go` runs out. The race costs one login, and blocking on a
wedged holder would cost the CLI. `lockWait` outlasts a healthy holder's slowest
refresh: a discovery read and a token request, each allowed `requestTimeout`,
then a keychain write. A waiter that gave up sooner would
refresh beside a busy holder from the same refresh token.

The lock is what keeps the grant alive, and two tests show it from both sides.
In both, goroutines in one process stand in for the processes, so neither test
takes the lock from a second process. Each goroutine has its own token source.
Under the lock, each source opens the lock file for itself, as a separate
process would. Together they spend an expired token's refresh token once, and
the grant survives. With the lock removed they all present that token, and the
provider revokes the grant. The unlocked run is the control: if it ever stops
revoking, the locked run has stopped proving anything.

### A refresh runs in a process of its own, so a killed caller cannot strand a rotated token

A CLI can die at any moment: a hook runner's deadline, a subprocess timeout or a
closed terminal kills it. When it dies after sending a refresh, the provider
still carries the refresh out. It rotates the refresh token and answers a
process that is gone. The store keeps the consumed token, the next command
presents it, and the provider revokes the grant. The lock cannot prevent this,
because the kernel releases a dead holder's lock at once.

```text
  caller ── refresh RT1 ──► provider          caller killed: RT2 never saved
                              │ RT1 → RT2
  next command ── RT1 ──────► provider        replay: grant revoked
```

So on Linux and macOS, `TokenSource` starts the CLI's own binary as a detach
process. The detach process starts the refresh process in a new session and
exits at once. The refresh process leads its own process group, and the system
reparents it, so neither a signal to the caller's group nor a walk of the
caller's process tree reaches it. It ignores `SIGHUP`, `SIGINT`, `SIGTERM` and
`SIGPIPE`. It takes the lock, re-reads the store, refreshes, saves, writes its
answer to a pipe, and exits. A killed caller loses only that answer. The next
command waits on the lock and then reads the saved token.

The package's `init` serves both roles, so a binary needs no change to its
`main`. A process takes a role only when this package started it with
`GOCLILOGIN_REFRESH_PROCESS` set. The caller rebuilds the answer's error, so
`errors.Is`, `errors.As`, `IsSessionRejected` and `ClassifySession` answer as
they would for a refresh made in the caller. A refresh stays in the caller in
four cases:

- the store is `NewTestTokenStore`'s memory
- a test binary's store is the keychain
- the binary cannot be started again
- Windows

A test binary's keyring may be go-keyring's `MockInit` mock. Its refresh
process would read the machine's real keychain instead. With a real login under
the test's client, it would refresh that login against the test's provider.

`TestTokenSource_ACallerKilledMidRefreshLeavesTheRotatedTokenStored` kills a
real caller process while the provider holds its refresh. The refresh process
saves the rotated token and the grant survives. Its control kills a caller that
refreshed in its own process, and the grant is revoked.

### `TokenSource` sends a refused refresh token once

When the provider refuses a refresh with `invalid_grant`, the grant is gone.
Presenting the same token again earns the same refusal, so every later command
on the machine would send one more refused request until a person logs in. On
2026-12-25 one such grant drew 791 refusals within 20 minutes, measured in the
provider's Traefik access log.

So the refusal is recorded beside the lock, naming the refresh token by its
SHA-256. `TokenSource` then sends no later refresh of that token. Its error
reports the recorded refusal instead. `IsSessionRejected` reads that error as a
refusal, so a status command still reports the session as rejected. Each login
stores a new refresh token. The record names the old one, so nothing has to
clear it by hand. Only `invalid_grant` is recorded. Another code, such as
`invalid_client` while a client's registration is being fixed, may clear
without a login.

## `Login` — the device grant, because approval has to work over SSH

A loopback redirect needs a browser that can reach a listener on the machine
running the CLI, which is false over SSH. The device grant moves approval to any
browser on any device and leaves the CLI polling, so logging in on a remote box
does not mean physically going to it.

`Login` takes a `func(DevicePrompt)` and never writes to a stream itself. The
caller owns presentation. `WriteInstructions` is the conventional rendering,
offered rather than imposed.

A login waiting for approval outlives a rate limit on the token endpoint. The
poll is x/oauth2's, which keeps going only on `authorization_pending` and
`slow_down`. An HTTP 429, or the OAuth error `temporarily_unavailable` that
Authelia sends when it rate-limits the endpoint itself, reaches that loop as
`slow_down`. The interval then grows by five seconds for every later poll
(RFC 8628 § 3.5). The poll stops on any other answer, a failed request, the
device code expiring, or the context ending. Give `Login` a context with a
deadline to stop sooner than the code's own expiry.

`WriteInstructions` prints `BrowserURL`, the verification URL with the code
already in it wherever the provider sends one. The bare verification page is not
enough on its own: Authelia takes a browser that is already signed in straight
past it, and there is then nowhere to type the code. The code is printed as well,
to check against the approval screen.

`OpenBrowser` opens that URL on the machine running the CLI, and sends the
launcher's output to the null device. A browser's startup warnings would
otherwise land between the code and the URL. The null device is an opened file
rather than `io.Discard`, because `os/exec` gives any other writer a pipe. The
command then waits until every process holding the pipe exits, and a browser
that `xdg-open` starts cold holds it. With `io.Discard`, the opener returns only
when the user closes that browser, and `Login` does not poll until then.

## `VerifySession` — a soft expiry told apart from a revoked grant

A stored token says what the machine holds, not what the provider will honor. A
status command reading only the local expiry will call a dead grant healthy and
promise a refresh that never happens.

`VerifySession` asks for a token the way a resource call does and reports
`SessionLive`, `SessionRejected`, or `SessionUnverified`. A live access token
answers with no call to the issuer. An expired one performs the refresh the
next call would have performed anyway. An unreachable provider proves nothing, so it
is its own state rather than being folded into either of the others.

`VerifySession` also reports `SessionUnverified` when nothing is stored. A
status command calls `TokenStore.Load` first and branches on `ErrNotLoggedIn`.

`IsSessionRejected` is the same question asked of an arbitrary error. A refresh
happens inside the transport of whichever request triggered it, so a refusal
reaches a command as that request's error. That error carries a URL and a raw
OAuth description, and names nothing the user can do about it.

`IsSessionRejected` counts only a refusal the provider states: an OAuth error
code, on any answer but a 5xx or a 429. The code `temporarily_unavailable` is
never a refusal, on any status, because it asks the client to try again later.
x/oauth2 returns `*oauth2.RetrieveError` for a proxy's 502 page and for a
provider shedding load as well. Neither says
anything about the grant, so both are `SessionUnverified`, and an outage sends
nobody to log in again. `ClassifySession` applies the same reading to a
`Token()` call's result.

## `TokenStore` — the keychain where there is one, a visible fallback where there is not

On Linux the keychain is the Secret Service over D-Bus, which WSL, containers and
headless hosts do not have. `go-keyring` fails there before any request is made,
with `exec: "dbus-launch": executable file not found in $PATH`, naming nothing
the user can act on. Refusing to store a token would make the CLI unusable on
exactly the machines whose only other route is a browser they do not have.

So the store falls back to a mode-600 file in `StateDir`, and **`Save` returns
which backend took it** rather than swallowing it:

```go
backend, err := store.Save(cfg.ClientID, token)
if backend == goclilogin.BackendFile {
    fmt.Fprintf(os.Stderr, "no OS keyring here — token saved to %s\n", store.FilePath())
}
```

A downgrade from keychain to plaintext is reported at the moment it happens.
`Load` prefers the keyring whenever it holds a token, so a host that gains a
provider later moves onto it with no re-login. `Load` reports its backend too,
so a status command can say which one is in play. `Delete` clears both, or a
file token outlives the logout meant to remove it. `Delete` revokes nothing at
the provider. The machine forgets the token.

The fallback is for a host that may have no keyring. Where a keyring
demonstrably exists and still refuses, `Save` returns an error instead of
writing plaintext. A macOS login keychain that will not unlock from an SSH
session is the common case, and there the error names
`security unlock-keychain`. Any other macOS keychain failure names no fix,
because its cause is not known. Its error carries the keychain's own failure
instead. The lock is a condition of the session, but a token
written to the file outlives it, because `Load` prefers the keyring only while
the keyring holds something. So the plaintext copy would go on being used long
after the reason for it had gone.

Every Mac has a login keychain, which is what makes that attributable: a
`security` failure there refused rather than being absent. A Secret Service error
carries no such guarantee, so it stays unattributed and keeps the fallback.

When nothing is stored anywhere *and* the keyring failed for a reason other than
an absent entry, `Load`'s error carries that reason and still matches
`ErrNotLoggedIn`. "Not logged in" and "your keychain is locked" need different
fixes, and a bare `ErrNotLoggedIn` sends the user to re-authenticate against a
store that was never the problem. Where the keyring is one the host has, the
error also matches `ErrKeyringRefused`, so test for that one first:

```go
_, _, err := store.Load(cfg.ClientID)
switch {
case errors.Is(err, goclilogin.ErrKeyringRefused):
    // print err rather than a login hint, because a login would not help
case errors.Is(err, goclilogin.ErrNotLoggedIn):
    // print the login hint
}
```

`Save` and `Delete` return an error matching `ErrKeyringRefused` for the same
refusal.

The fallback is a Unix concern in practice. Windows uses `wincred`, which is
always present, and it has no POSIX mode bits: `os.Chmod` there toggles only the
read-only flag. If the fallback ever does run on Windows, the file's protection
is whatever ACL the user's profile directory carries, not `0600`.

## `ClientCredentialsTokenSource` — a service authenticates as itself, never as a person

A scheduler running the CLI unattended has no person to approve a device login.
Borrowing a person's login makes the service act as them. A confidential client
using the client-credentials grant (RFC 6749 § 4.4) is the service's own identity
instead:

```go
deployment, err := goclilogin.LoadDeployment(ctx, "myapp", apiFlag)
secret := os.Getenv("MYAPP_CLIENT_SECRET") // wherever the caller keeps it
source, err := goclilogin.ClientCredentialsTokenSource(ctx, goclilogin.ServiceClient{
    Issuer:   deployment.Issuer.Value,
    ClientID: deployment.ClientID.Value, // myapp-svc-scheduler, from the config file
    Scopes:   []string{"myapp.items.read"},
}, secret)
client := oauth2.NewClient(ctx, source)
```

A service's client id comes from its config file like any other client's. The
secret never goes in that file, which is not a secret store.
`ClientCredentialsTokenSource` takes the secret as an argument and reads no
environment. Where the secret lives, and what the variable is called, is the
CLI's decision, as the client id already is.

`myapp-svc-scheduler` is never what `goclilogin.ClientID(product)` returns.
That function names the public device-grant client for one machine, which holds
no secret and cannot use this grant. Registering that id as confidential breaks
the device login on that host.

Give the service's client a name your API can tell from a person's, such as a
`-svc-` prefix. The API then admits it as the service, limited to its scopes,
and never as a user.

`Scopes` is sent as given. An empty list is refused before any request.
Authelia grants only the scopes a request names, so a request naming none would
get a token whose `scp` is empty. `DefaultScopes` does not apply. Its `openid`
and `offline_access` mean nothing to this grant, and Authelia's validator rejects
a client-credentials client holding either.

Tokens live in process memory. A new one is requested once the last expires.
Nothing is written to the keychain or the state directory, and no lock is taken.
The grant issues no refresh token, so there is nothing to store and no rotation
for processes to race on.

The client authenticates with HTTP Basic, which RFC 6749 § 2.3.1 requires every
provider to support. The provider answers a wrong secret with a 401
`invalid_client` and an unheld scope with a 400 `invalid_scope`.
`ClassifySession` reports both as `SessionRejected`. What fixes either is the
secret or the client's registration, not a login.

## `CommandTokenSource` — a token handed by something else on the machine, asked for again as it expires

A workload whose tokens come from a broker holds no secret and no login. A pod
whose platform exchanges its workload identity for a short-lived token is one.
The CLI runs a command for each token it needs, as AWS `credential_process`
and kubectl's exec credential plugins do. The config file names the command:

```toml
api = "https://myapp.example.com"
token_command = ["broker", "token", "myapp"]
```

```go
deployment, err := goclilogin.LoadDeployment(ctx, "myapp", apiFlag)
if deployment.HandsTokens() {
    source, err := goclilogin.CommandTokenSource(ctx, deployment.TokenCommand.Argv())
    client := oauth2.NewClient(ctx, source)
}
```

The command prints the JSON a token endpoint answers with (RFC 6749 § 5.1):
`access_token`, and optionally `token_type` and `expires_in`. Any script that
calls a token endpoint and prints its answer is a valid command. A token is
reused until `expires_in` runs out, counted from when the command started, and
one without `expires_in` is reused for the life of the process. A token type
other than `Bearer` is refused.

`token_command` is an argv, never a shell line. A file setting it needs only
`api`, because the CLI never logs in, and `DeploymentForLogin` refuses it.
`WriteDeployment` prints the command beside the other values.

A command that exits non-zero is a `*TokenCommandError` carrying its stderr.
`ClassifySession` reports it as `SessionUnverified`, because no provider stated
a refusal. What fixes it is whatever the command talks to, so a CLI's message
names the command, never `auth login`.

## `Config` — one product on one machine, logging in to one deployment

| Field | Required | Default |
| --- | --- | --- |
| `Issuer` | yes | — |
| `ClientID` | yes | — |
| `KeyringService` | yes | — |
| `Scopes` | no | `openid`, `profile`, `offline_access` |
| `StateDir` | no | `StateDir(KeyringService)` |

`Issuer` and `ClientID` are the config file's `issuer` and `client_id`, read
through `LoadDeployment`. Tokens are keyed by `ClientID` within
`KeyringService`, so several products and machines sharing a keychain do not
collide.

`StateDir` holds the refresh lock and the fallback token file. Both are state
this tool writes, so they live together. `StateDir(name)` is
`$XDG_STATE_HOME/<name>`, or `~/.local/state/<name>` where that variable is
unset. Where no home directory resolves, it is empty. The fallback file then
refuses rather than dropping a token somewhere shared, and the refresh runs
unlocked.

`ClientID(product)` spells the conventional per-machine id from the hostname's
first label, lowercased: `myapp` on a host reporting `laptop.example.lan` gives
`myapp-cli-laptop`. Login writes it to a config file that names no client. One
client per machine keeps a token revocable on both axes.

`offline_access` is what yields the refresh token. A provider-specific
authorization scope is deliberately not in the default. Authelia's
`bearer.authz`, for one, permits only `authorization_code`, `refresh_token` and
`client_credentials` alongside it, which rules out the device grant entirely.

## `NewTestTokenStore` — a consumer's tests never touch the real keychain

`NewTestTokenStore(cfg)` returns a store whose keyring is an in-memory map, so a
consumer can test its own command wiring without writing to the real keychain.
The keychain is shared machine state and a test must not touch it. Point
`cfg.StateDir` at a `t.TempDir()` so the fallback file lands there too.

`LoadDeployment` reads `$XDG_CONFIG_HOME`, so `t.Setenv("XDG_CONFIG_HOME",
t.TempDir())` gives a test a config file of its own. `LoadDeploymentFrom` takes
a path under `t.TempDir()` directly.

## Linux, macOS and Windows all build and pass the tests

Locking is [`gofrs/flock`](https://github.com/gofrs/flock), which uses
`LockFileEx` on Windows and `flock` on Linux and macOS. Releases are cut only
from a commit that builds, vets and passes `go test -race` on all three.

## What it deliberately does not do

It is not a general OIDC client. It has no ID token verification, no
back-channel logout, no DPoP and no mTLS-bound tokens. A CLI whose API verifies
tokens server-side against the provider's JWKS does not need those. One that
does need them wants [zitadel/oidc](https://github.com/zitadel/oidc) instead.

It ships no command layer and imports no CLI framework. Each consumer's `auth`
commands are its own, built on the functions above.
