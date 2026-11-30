package fakeworld

import (
	"encoding/json"
	"fmt"
	"io"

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
		line, err := json.Marshal([]any{f.T, kind, f.Data})
		if err != nil {
			return err
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return nil
}
