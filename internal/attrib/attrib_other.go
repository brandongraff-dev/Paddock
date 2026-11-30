//go:build !linux && !darwin && !windows

package attrib

import (
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

const snapshotInterval = time.Second

func osLookup(int) (event.Proc, bool) { return event.Proc{}, false }
func osSnapshot() []event.Proc        { return nil }
