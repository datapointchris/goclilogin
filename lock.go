package goclilogin

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

// keychainWriteAllowance is how long a holder may spend saving the refreshed
// token. A Secret Service call over D-Bus waits up to 25 seconds for its answer
// by default, so the allowance sits above that.
const keychainWriteAllowance = 30 * time.Second

// lockWait bounds how long a process waits for the holder to finish. A holder
// may spend a whole requestTimeout reading the discovery document, another on
// the refresh, and then write the keychain. A waiter that gave up sooner would
// refresh beside a holder that is busy rather than wedged. Both would present
// one refresh token, and preventing that replay is why the lock exists.
func lockWait() time.Duration {
	return 2*requestTimeout + keychainWriteAllowance
}

// lockPoll is how often a waiter retries. Short enough that the common case — a
// holder finishing in well under a second — is not padded by it.
const lockPoll = 20 * time.Millisecond

// lockRefresh takes the machine-wide refresh lock for clientID and returns the
// release. The lock lives on an open file descriptor, so the kernel drops it if
// the process dies and a crash never leaves a lock file blocking the next run.
//
// Every failure degrades to an unlocked refresh rather than to an unusable CLI:
// no state directory, an unwritable one, or a holder still wedged after
// lockWait. A holder that has outlived every bound it runs under is wedged, and
// blocking forever on it would be a worse failure than the race being
// prevented.
func lockRefresh(dir, clientID string) func() {
	noop := func() {}
	if dir == "" {
		return noop
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return noop
	}

	lock := flock.New(filepath.Join(dir, clientID+".refresh.lock"))
	ctx, cancel := context.WithTimeout(context.Background(), lockWait())
	defer cancel()

	locked, err := lock.TryLockContext(ctx, lockPoll)
	if err != nil || !locked {
		_ = lock.Close()
		return noop
	}
	return func() { _ = lock.Unlock() }
}
