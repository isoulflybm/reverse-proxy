// Package version holds build-time information injected via -ldflags.
package version

import "fmt"

var (
	Version          = "1.0.0"
	Commit           = "unknown"
	Date             = "unknown"
	DefaultServerURL = "wss://hosto.sytes.net/_tunnel"
)

func String() string {
	return fmt.Sprintf("reverse-tunnel %s (commit %s, built %s)", Version, Commit, Date)
}
