package procutil

import "fmt"

// InterruptCommand is the command an operator runs by hand to stop process pid
// on goos. Windows has no command that delivers Ctrl-C to another console
// process, so the command there is a forced stop.
func InterruptCommand(goos string, pid int) string {
	if goos == "windows" {
		return fmt.Sprintf("taskkill /PID %d /F", pid)
	}
	return fmt.Sprintf("kill -INT %d", pid)
}

// InspectCommand is the command that shows whether pid is still running.
func InspectCommand(goos string, pid int) string {
	if goos == "windows" {
		return fmt.Sprintf(`tasklist /FI "PID eq %d"`, pid)
	}
	return fmt.Sprintf("ps -p %d", pid)
}

// TerminateCommand is the command that ends pid when a graceful stop was not
// honoured.
func TerminateCommand(goos string, pid int) string {
	if goos == "windows" {
		return fmt.Sprintf("taskkill /PID %d /F", pid)
	}
	return fmt.Sprintf("kill -TERM %d", pid)
}

// ElevationAdvice tells the operator how to run a command with more privilege.
func ElevationAdvice(goos string) string {
	if goos == "windows" {
		return "re-run from an elevated prompt (Run as administrator)"
	}
	return "re-run with sudo"
}
