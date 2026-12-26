//go:build !unix

package goclilogin

import (
	"os"
	"syscall"
)

// refreshProcessSupported is false where no new session can be started, so a
// refresh stays in the caller's process.
const refreshProcessSupported = false

func ownExecutable() (string, error) { return os.Executable() }

func newSessionAttributes() *syscall.SysProcAttr { return nil }

func ignoreTerminationSignals() {}
