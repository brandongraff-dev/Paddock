//go:build !linux && !darwin && !windows

package watch

import (
	"os"
	"time"
)

func atimeOf(fi os.FileInfo) time.Time { return fi.ModTime() }
