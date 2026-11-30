package watch

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// Linux backends, best first:
//
//  1. fanotify (needs root / CAP_SYS_ADMIN): the kernel tells us the PID of
//     every open/read of a marked inode. Marks are per-inode, so they follow
//     the file even if renamed.
//  2. inotify (any user): sees IN_OPEN/IN_ACCESS but not WHO, so PID = 0.
//  3. poll: atime/mtime stat polling.
//
// Alternative not used here: auditd. `auditctl -w <file> -p r -k paddock`
// logs reads with pid/exe to /var/log/audit/audit.log. It needs auditd
// running and root as well, and parsing its log is more fragile than
// fanotify, so Paddock only documents it.

type linuxWatcher struct {
	mu       sync.Mutex
	name     string
	degraded string
}

func newPlatform() event.Watcher { return &linuxWatcher{name: "fanotify"} }

func (w *linuxWatcher) Name() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.name
}

// Degraded returns why a weaker backend than fanotify is in use ("" if none).
func (w *linuxWatcher) Degraded() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.degraded
}

func (w *linuxWatcher) set(name, why string) {
	w.mu.Lock()
	w.name, w.degraded = name, why
	w.mu.Unlock()
}

// Describe reports what the backend can do for `paddock doctor`.
func Describe() (string, bool, string) {
	if os.Geteuid() == 0 {
		return "fanotify", false, "running as root: process attribution via fanotify"
	}
	return "inotify", true, "run with sudo for process attribution (fanotify); without it Paddock sees THAT a decoy was opened but not by whom"
}

func (w *linuxWatcher) Run(ctx context.Context, paths []string, out chan<- event.Bite) error {
	d := newDeduper()
	err := runFanotify(ctx, paths, d, out)
	if err == nil || ctx.Err() != nil {
		return nil
	}
	if !errors.Is(err, errUnavailable) {
		return err
	}
	w.set("inotify", "fanotify unavailable ("+err.Error()+"); no PID attribution")
	err = runInotify(ctx, paths, d, out)
	if err == nil || ctx.Err() != nil {
		return nil
	}
	w.set("poll", "fanotify and inotify unavailable ("+err.Error()+"); polling atime")
	return NewPoll(500*time.Millisecond).Run(ctx, paths, out)
}

var errUnavailable = errors.New("backend unavailable")

// ---- fanotify ----

const fanMetaLen = 24 // sizeof(struct fanotify_event_metadata)

// fanMetaVersion is FANOTIFY_METADATA_VERSION.
const fanMetaVersion = 3

func runFanotify(ctx context.Context, paths []string, d *deduper, out chan<- event.Bite) error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_LARGEFILE)
	if err != nil {
		return fmt.Errorf("%w: %v", errUnavailable, err)
	}
	defer unix.Close(fd)
	set := newPathSet(paths)
	marked := 0
	for _, p := range paths {
		if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_OPEN|unix.FAN_ACCESS, unix.AT_FDCWD, p); err == nil {
			marked++
		}
	}
	if marked == 0 && len(paths) > 0 {
		return fmt.Errorf("%w: could not mark any decoy", errUnavailable)
	}
	buf := make([]byte, 64*1024)
	for ctx.Err() == nil {
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, 250)
		if err == unix.EINTR || n == 0 {
			continue
		}
		if err != nil {
			return err
		}
		nr, err := unix.Read(fd, buf)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		for off := 0; off+fanMetaLen <= nr; {
			evLen := int(binary.NativeEndian.Uint32(buf[off:]))
			if evLen < fanMetaLen || off+evLen > nr {
				break
			}
			if vers, mlen := buf[off+4], int(binary.NativeEndian.Uint16(buf[off+6:])); vers != fanMetaVersion || mlen != fanMetaLen {
				// a layout we do not know: decoding it would invent bites, so hand over to inotify
				return fmt.Errorf("%w: unexpected fanotify metadata (version %d, length %d)", errUnavailable, vers, mlen)
			}
			mask := binary.NativeEndian.Uint64(buf[off+8:])
			efd := int(int32(binary.NativeEndian.Uint32(buf[off+16:])))
			pid := int(int32(binary.NativeEndian.Uint32(buf[off+20:])))
			off += evLen
			if efd < 0 { // queue overflow
				continue
			}
			p, ok := fdPath(efd, set)
			unix.Close(efd)
			if !ok {
				continue
			}
			op := "open"
			if mask&unix.FAN_ACCESS != 0 {
				op = "read"
			}
			d.send(ctx, out, event.Bite{Time: time.Now(), Path: p, PID: pid, Op: op})
		}
	}
	return nil
}

// fdPath maps an event fd back to a watched path via /proc/self/fd (readlink
// and stat only, never a read of the file).
func fdPath(fd int, set *pathSet) (string, bool) {
	link := "/proc/self/fd/" + strconv.Itoa(fd)
	if t, err := os.Readlink(link); err == nil {
		if p, ok := set.lookup(t); ok {
			return p, true
		}
	}
	// Hard link / bind mount: compare inodes.
	fi, err := os.Stat(link)
	if err != nil {
		return "", false
	}
	for _, p := range set.m {
		if pi, err := os.Stat(p); err == nil && os.SameFile(fi, pi) {
			return p, true
		}
	}
	return "", false
}

// ---- inotify ----

func runInotify(ctx context.Context, paths []string, d *deduper, out chan<- event.Bite) error {
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return fmt.Errorf("%w: %v", errUnavailable, err)
	}
	defer unix.Close(fd)
	wds := map[int]string{}
	for _, p := range paths {
		if wd, err := unix.InotifyAddWatch(fd, p, unix.IN_OPEN|unix.IN_ACCESS); err == nil {
			wds[wd] = p
		}
	}
	if len(wds) == 0 && len(paths) > 0 {
		return fmt.Errorf("%w: could not watch any decoy", errUnavailable)
	}
	buf := make([]byte, 16*1024)
	for ctx.Err() == nil {
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, 250)
		if err == unix.EINTR || n == 0 {
			continue
		}
		if err != nil {
			return err
		}
		nr, err := unix.Read(fd, buf)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		for off := 0; off+unix.SizeofInotifyEvent <= nr; {
			wd := int(int32(binary.NativeEndian.Uint32(buf[off:])))
			mask := binary.NativeEndian.Uint32(buf[off+4:])
			nameLen := int(binary.NativeEndian.Uint32(buf[off+12:]))
			off += unix.SizeofInotifyEvent + nameLen
			p, ok := wds[wd]
			if !ok || mask&(unix.IN_OPEN|unix.IN_ACCESS) == 0 {
				continue
			}
			op := "open"
			if mask&unix.IN_ACCESS != 0 {
				op = "read"
			}
			d.send(ctx, out, event.Bite{Time: time.Now(), Path: p, Op: op})
		}
	}
	return nil
}
