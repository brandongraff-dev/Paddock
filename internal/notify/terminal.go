package notify

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
)

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
)

func sevColor(sev string) string {
	switch sev {
	case event.SevHigh:
		return "\x1b[31m"
	case event.SevMedium:
		return "\x1b[33m"
	default:
		return "\x1b[36m"
	}
}

type painter bool

func (p painter) wrap(code, s string) string {
	if !p {
		return s
	}
	return code + s + ansiReset
}

// horseArt returns the mascot, sticking out of the stable door.
func horseArt(eye string) []string {
	return []string{
		` .------.`,
		` |  /\  |    ,~~.`,
		` | /  \ |_.-' ` + eye + ` \_`,
		` | |  |  .  (  .--~~' >`,
		` | |  |     \  \`,
		` '------'    /\_/\_\`,
	}
}

var moods = map[string]struct{ eye, line string }{
	"calm":   {"-", "all quiet in the paddock."},
	"alert":  {"o", "ears up. something is near the stable."},
	"caught": {"O", "CAUGHT. the stable door was open."},
	"neigh":  {">", "NEIGH! somebody touched the hay."},
}

// Horse draws the pixel-ish mascot. mood is calm, alert, caught or neigh;
// anything else is treated as calm.
func Horse(w io.Writer, mood string) {
	m, ok := moods[strings.ToLower(mood)]
	if !ok {
		m = moods["calm"]
	}
	for _, l := range horseArt(m.eye) {
		fmt.Fprintln(w, l)
	}
	fmt.Fprintln(w, " "+m.line)
}

// Terminal prints the alert for a catch: a horse bolting from the stable
// door, a CAUGHT banner, the process chain as an arrow tree, the decoy, the
// time and the catch id. With color=false the output is plain ASCII.
func Terminal(w io.Writer, c event.Catch, color bool) {
	p := painter(color)
	sc := sevColor(c.Severity)
	sev := c.Severity
	if sev == "" {
		sev = event.SevLow
	}

	for _, l := range horseArt("O") {
		fmt.Fprintln(w, p.wrap(sc, l))
	}
	banner := " ==== CAUGHT [" + strings.ToUpper(clean(sev, 10)) + "] ===="
	if len(c.Chain) == 0 {
		banner = " ==== CAUGHT [UNRATED: process not named] ===="
	}
	if c.Simulated {
		banner = " ==== CAUGHT (drill) ===="
	}
	fmt.Fprintln(w, p.wrap(ansiBold+sc, banner))

	decoy := shortPath(c.DecoyPath)
	if c.DecoyKind != "" {
		decoy += " (" + clean(c.DecoyKind, 20) + ")"
	}
	fmt.Fprintf(w, " %s %s\n", p.wrap(ansiDim, "decoy:"), decoy)
	fmt.Fprintf(w, " %s %s\n", p.wrap(ansiDim, "time: "), c.Time.Local().Format("15:04:05 Mon 2 Jan 2006"))
	fmt.Fprintf(w, " %s %s\n", p.wrap(ansiDim, "id:   "), clean(c.ID, 64))

	fmt.Fprintln(w, " "+p.wrap(ansiDim, "who:"))
	for _, l := range chainTree(c.Chain) {
		fmt.Fprintln(w, p.wrap(sc, l[:strings.Index(l, "|")])+l[strings.Index(l, "|")+1:])
	}
	if c.Simulated {
		fmt.Fprintln(w, " "+p.wrap(ansiDim, "(drill: nothing real was touched)"))
	}
}

// chainTree draws root-most parent first, reader last. Each line has a '|'
// separating the (colored) branch drawing from the label.
func chainTree(chain []event.Proc) []string {
	if len(chain) == 0 {
		return []string{"   |(unknown process: it exited before it could be read, or Paddock has no admin rights; `paddock arm` can fix that)"}
	}
	labels := make([]string, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		labels = append(labels, procLabel(chain[i]))
	}
	const maxShown = 5
	if len(labels) > maxShown { // keep the root and the last maxShown-2
		keep := append([]string{labels[0], "..."}, labels[len(labels)-(maxShown-2):]...)
		labels = keep
	}
	out := make([]string, len(labels))
	for i, l := range labels {
		if i == 0 {
			out[i] = "   |" + l
			continue
		}
		suffix := ""
		if i == len(labels)-1 {
			suffix = "   <- read the decoy"
		}
		out[i] = "   " + strings.Repeat("  ", i-1) + "`-> |" + l + suffix
	}
	return out
}

func procLabel(p event.Proc) string {
	if len(p.Cmdline) > 0 {
		cmd := append([]string{filepath.Base(p.Cmdline[0])}, p.Cmdline[1:]...)
		return clean(strings.Join(cmd, " "), 48)
	}
	if p.Name != "" {
		return clean(p.Name, 48)
	}
	return "?"
}

func shortPath(p string) string {
	p = clean(p, 120)
	if h := config.UserHome(); h != "" && h != "." && strings.HasPrefix(p, h) {
		return "~" + strings.TrimPrefix(p, h)
	}
	return p
}
