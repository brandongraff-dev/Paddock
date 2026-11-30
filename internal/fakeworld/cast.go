package fakeworld

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// ExportCast writes the session as an asciinema v2 .cast file: a JSON header
// line, then one [time, "o"|"i", data] line per frame. Thief input is "i".
func ExportCast(s event.Session, w io.Writer) error {
	hdr := map[string]any{
		"version":   2,
		"width":     100,
		"height":    30,
		"timestamp": s.Started.Unix(),
		"title":     fmt.Sprintf("Paddock %s session from %s", s.Service, s.Remote),
		"env":       map[string]string{"SHELL": "/bin/bash", "TERM": "xterm-256color"},
	}
	b, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return err
	}
	for _, f := range s.Frames {
		kind := "o"
		if f.Dir == "in" {
			kind = "i"
		}
		line, err := json.Marshal([]any{f.T, kind, castSafe(f.Data)})
		if err != nil {
			return err
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// castSafe makes thief-controlled bytes harmless to replay: a .cast is played
// in a real terminal, so ESC and the other control characters (OSC 52
// clipboard writes, title changes, cursor tricks that hide commands) are shown
// as visible text, and bidi overrides that reorder what is displayed are
// dropped. Newlines, tabs and carriage returns stay so the replay looks right.
func castSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteRune(r)
		case r == 0x1b:
			b.WriteString("^[")
		case r < 0x20 || r == 0x7f:
			b.WriteString("^" + string(rune(r^0x40)))
		case r >= 0x80 && r < 0xa0:
			b.WriteString("?")
		case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c:
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
