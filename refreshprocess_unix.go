//go:build unix

package goclilogin

import (
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

const refreshProcessSupported = true

// ownExecutable is the binary this process runs. On Linux it is /proc/self/exe,
// which still runs this binary after an update has replaced the file on disk.
func ownExecutable() (string, error) {
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/proc/self/exe"); err == nil {
			return "/proc/self/exe", nil
		}
	}
	return os.Executable()
}

func newSessionAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

// ignoreTerminationSignals keeps the refresh process alive through the signals
// that a terminal, a supervisor or a closed answer pipe sends. Only SIGKILL sent
// to its own process id still ends it.
func ignoreTerminationSignals() {
	signal.Ignore(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE)
}
