package attrib

import (
	"strings"
	"testing"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func TestTrimProcCapsCommandLines(t *testing.T) {
	big := strings.Repeat("x", 100000)
	p := trimProc(event.Proc{Cmdline: []string{"sh", "-c", big, big}})
	n := 0
	for _, a := range p.Cmdline {
		n += len(a) + 1
	}
	if n > maxCmdBytes+len(p.Cmdline) || p.Cmdline[0] != "sh" {
		t.Fatalf("cmdline not capped: %d bytes, %d args", n, len(p.Cmdline))
	}
	many := make([]string, 1000)
	if got := trimProc(event.Proc{Cmdline: many}); len(got.Cmdline) > maxArgs {
		t.Fatal("too many args kept")
	}
}
