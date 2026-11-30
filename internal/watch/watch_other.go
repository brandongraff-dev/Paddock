//go:build !linux && !darwin && !windows

package watch

import (
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func newPlatform() event.Watcher { return NewPoll(500 * time.Millisecond) }

// Describe reports what the backend can do for `paddock doctor`.
func Describe() (string, bool, string) {
	return "poll", false, "no process attribution on this OS; reads are detected by access-time changes only"
}
