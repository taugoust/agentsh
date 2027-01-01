//go:build linux

package netmonitor

import "strings"

var platformTransparentCommands = map[string]bool{
	"busybox": true,
	"doas":    true,
	"strace":  true,
	"ltrace":  true,
}

func isPlatformTransparentCommand(basename string) bool {
	if platformTransparentCommands[basename] {
		return true
	}
	if strings.HasPrefix(basename, "ld-linux") {
		return true
	}
	return false
}

// RunsPayloadInProcess reports whether a transparent wrapper runs its payload in its own
// process, without another execve: busybox applets and the dynamic loader.
func RunsPayloadInProcess(basename string) bool {
	return basename == "busybox" || strings.HasPrefix(basename, "ld-linux")
}
