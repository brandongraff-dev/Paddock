//go:build !windows

package watch

// Cleanup removes OS-level audit state added for the given decoys. Only
// Windows adds any (SACL entries); elsewhere it is a no-op.
func Cleanup(paths []string) error { return nil }
