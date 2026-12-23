package goclilogin

import (
	"errors"
	"os/exec"
)

// ErrKeyringRefused reports a keyring that this host has and that would not
// answer, such as a macOS login keychain that is locked. What fixes it is the
// keyring, never a login, and the error matching it names the fix where one is
// known. TokenStore's Save, Load and Delete each return an error matching it.
//
// Load's error matches ErrNotLoggedIn as well, because no token was read. Test
// for ErrKeyringRefused first where the two need different advice. A keyring
// that may not exist at all, such as a Secret Service nothing answers for, does
// not match, because a login there falls back to the file.
var ErrKeyringRefused = errors.New("the OS keyring refused")

// errSecInteractionNotAllowed is what macOS reports when a keychain operation
// would have to put a dialog on screen and the session has nowhere to put one.
// The OSStatus is -25308 and an exit status carries only its low byte, which is
// 36 — so what reaches Go is a bare "exit status 36", the sentence security
// printed having gone to a stderr go-keyring does not capture.
const errSecInteractionNotAllowed = 36

// keyringCause is why the OS keyring would not hold a token. Two of these have
// remedies that are wrong for each other, so it is a value a caller branches on
// rather than a sentence a caller would have to read.
type keyringCause int

const (
	// keyringUnattributed is a failure this cannot separate into a keyring that
	// is missing and one that is refusing. Nothing in a Secret Service error
	// distinguishes a host that has no bus from one whose keyring is locked, and
	// picking one costs more than saying nothing.
	keyringUnattributed keyringCause = iota

	// keyringLocked is a keyring that is present and will not unlock without a
	// session that can prompt. It has a named fix, which is what separates it
	// from keyringRefused.
	keyringLocked

	// keyringRefused is a keyring that is present and failed for a reason it did
	// not explain. Naming a fix here would be guessing at an OSStatus nobody has
	// measured.
	keyringRefused
)

// keyringPresent reports a keyring this host demonstrably has. It is the fact
// Save needs: a token goes to plaintext only where there may be nowhere better
// to put it, and a keyring known to exist means there is somewhere better.
func (c keyringCause) keyringPresent() bool {
	return c == keyringLocked || c == keyringRefused
}

func (c keyringCause) String() string {
	switch c {
	case keyringLocked:
		return "locked"
	case keyringRefused:
		return "refused"
	default:
		return "unattributed"
	}
}

// keyringDiagnosis is the attributed cause and the sentence built from it. The
// cause is the value; Reason is what a renderer does with it.
//
// It is an error so that Save can refuse with it directly, and it unwraps to the
// provider's own failure so a caller that wants the exit status can still reach
// it rather than parsing Reason back apart.
type keyringDiagnosis struct {
	Cause  keyringCause
	Reason string
	err    error
}

func (d keyringDiagnosis) Error() string { return d.Reason }
func (d keyringDiagnosis) Unwrap() error { return d.err }

// Is matches ErrKeyringRefused where the keyring is one this host has.
func (d keyringDiagnosis) Is(target error) bool {
	return target == ErrKeyringRefused && d.Cause.keyringPresent()
}

// diagnoseKeyring attributes a keyring failure before either cause is blamed. A
// keyring that is absent and one that is locked need different fixes, so a
// message that guesses sends the user to the wrong one. Save and Load both build
// their message from this, so the same failure reads the same whichever door the
// user came in.
//
// goos is a parameter rather than a read of runtime.GOOS so that every branch is
// reachable from a test on any host. A darwin-only branch behind a build tag
// would be exercised only on a Mac, and the machines this fires on are the ones
// nobody is watching.
func diagnoseKeyring(goos string, err error) keyringDiagnosis {
	if goos == "darwin" {
		// Every Mac has a login keychain, so a failure here is one that refused
		// and never one that was absent. That is the whole attribution: no error
		// string is parsed, so nothing about it can drift.
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == errSecInteractionNotAllowed {
			return keyringDiagnosis{
				Cause: keyringLocked,
				Reason: "the login keychain is locked and this session cannot prompt to unlock it" +
					" — run `security unlock-keychain` in this session first" +
					" (an SSH session is the usual way to land here: it does not inherit the console session's keychain access)",
				err: err,
			}
		}
		return keyringDiagnosis{
			Cause:  keyringRefused,
			Reason: "the login keychain refused: " + err.Error(),
			err:    err,
		}
	}

	return keyringDiagnosis{
		Cause:  keyringUnattributed,
		Reason: "the OS keyring is unavailable (" + err.Error() + ")",
		err:    err,
	}
}
