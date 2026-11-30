// Package card renders the shareable "caught card" as a self-contained SVG.
package card

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"html"
	"regexp"
	"strings"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// Options controls rendering. When Redact is set, Username, Home and Hostname are scrubbed.
type Options struct {
	Redact   bool
	Username string
	Home     string
	Hostname string
}

var secretRes = []*regexp.Regexp{
	regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b`),
	regexp.MustCompile(`\b(?:ghp|gho|ghs|ghu|github_pat|glpat|npm|xox[abp])[_-][A-Za-z0-9_\-]{10,}`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{10,}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]+-----`),
	regexp.MustCompile(`\b[A-Za-z0-9+/_\-]{32,}={0,2}`),
}

// Redact scrubs home path, username, hostname and token-like strings.
func Redact(s string, o Options) string {
	if home := strings.TrimRight(o.Home, `/\`); len(home) > 1 {
		fwd := strings.ReplaceAll(home, `\`, `/`)
		bwd := strings.ReplaceAll(home, `/`, `\`)
		dbl := strings.ReplaceAll(bwd, `\`, `\\`)
		for _, v := range []string{dbl, bwd, fwd} {
			s = replaceFold(s, v, "~")
		}
	}
	if len(o.Username) >= 2 {
		s = replaceFold(s, o.Username, "user")
	}
	if len(o.Hostname) >= 2 {
		s = replaceFold(s, o.Hostname, "host")
	}
	for _, re := range secretRes {
		s = re.ReplaceAllString(s, "[redacted]")
	}
	return s
}

func replaceFold(s, old, repl string) string {
	if old == "" {
		return s
	}
	return regexp.MustCompile(`(?i)`+regexp.QuoteMeta(old)).ReplaceAllLiteralString(s, repl)
}

func esc(s string) string {
	s = strings.Map(func(r rune) rune {
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			return -1 // bidi overrides can make a spoofed name render reversed
		}
		return r
	}, s)
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func kindLabel(k string) string {
	switch k {
	case event.KindSSH:
		return "SSH private key"
	case event.KindAWS:
		return "AWS credentials"
	case event.KindKube:
		return "Kubernetes config"
	case event.KindEnv:
		return ".env secrets file"
	case event.KindWallet:
		return "crypto wallet"
	case event.KindRecovery:
		return "wallet recovery phrase"
	}
	if k == "" {
		return "decoy credential"
	}
	return k
}

func sevColors(s string) (fill, ink, label string) {
	switch s {
	case event.SevHigh:
		return "#e67350", "#12100e", "HIGH"
	case event.SevMedium:
		return "#9fc2d8", "#12100e", "MEDIUM"
	default:
		return "#3a342d", "#ece6da", "LOW"
	}
}

func shortHash(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// SVG renders the 1200x630 caught card.
func SVG(c event.Catch, o Options) string {
	clean := func(s string, n int) string {
		if o.Redact {
			s = Redact(s, o)
		}
		return esc(trunc(s, n))
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }

	w(`<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="Paddock caught card">`)
	w(`<defs><filter id="grain" x="0" y="0" width="100%%" height="100%%"><feTurbulence type="fractalNoise" baseFrequency="0.8" numOctaves="2" stitchTiles="stitch"/><feColorMatrix type="saturate" values="0"/><feComponentTransfer><feFuncA type="table" tableValues="0 0.07"/></feComponentTransfer></filter>`)
	w(`<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#12100e"/><stop offset="1" stop-color="#0b0a09"/></linearGradient></defs>`)
	w(`<rect width="1200" height="630" fill="url(#bg)"/><rect width="1200" height="630" filter="url(#grain)"/>`)
	w(`<rect x="16" y="16" width="1168" height="598" fill="none" stroke="#2a251f" stroke-width="2"/>`)

	// horse
	w(`<g transform="translate(60,50)" shape-rendering="crispEdges">%s</g>`, horseRects(10))
	w(`<rect x="60" y="212" width="160" height="6" fill="#2a251f"/>`)

	// headline
	const sans = `Inter, 'Segoe UI', Helvetica, Arial, sans-serif`
	const serif = `Newsreader, Georgia, 'Times New Roman', serif`
	const mono = `'JetBrains Mono', ui-monospace, Menlo, Consolas, monospace`
	head, headFill := "CAUGHT", "#e67350"
	if c.Simulated { // a cropped screenshot must never pass as a real catch
		head, headFill = "DRILL", "#7d7468"
	}
	w(`<g transform="rotate(-3 640 130)"><text x="260" y="170" font-family="%s" font-size="140" font-weight="800" fill="%s" letter-spacing="6" stroke="%s" stroke-width="2">%s</text></g>`, serif, headFill, headFill, head)
	w(`<text x="264" y="214" font-family="%s" font-size="26" fill="#9fc2d8">a process read a decoy credential</text>`, serif)

	// meta row: kind, severity, simulated
	fill, ink, lab := sevColors(c.Severity)
	w(`<text x="60" y="286" font-family="%s" font-size="20" fill="#9fc2d8" letter-spacing="2">DECOY</text>`, sans)
	w(`<text x="150" y="286" font-family="%s" font-size="26" fill="#ece6da">%s</text>`, mono, esc(kindLabel(c.DecoyKind)))
	w(`<rect x="860" y="262" width="150" height="34" rx="17" fill="%s"/><text x="935" y="286" text-anchor="middle" font-family="%s" font-size="18" font-weight="700" fill="%s">%s</text>`, fill, sans, ink, lab)
	if c.Simulated {
		w(`<rect x="1026" y="262" width="114" height="34" rx="17" fill="none" stroke="#9fc2d8" stroke-width="2"/><text x="1083" y="286" text-anchor="middle" font-family="%s" font-size="16" font-weight="700" fill="#9fc2d8">SIMULATED</text>`, sans)
	}

	// chain
	chain := c.Chain
	if len(chain) > 5 {
		chain = chain[:5]
	}
	w(`<text x="60" y="340" font-family="%s" font-size="18" fill="#9fc2d8" letter-spacing="2">PROCESS CHAIN</text>`, sans)
	for i, p := range chain {
		x := 60 + i*(190+40)
		stroke := "#4a4238"
		if i == 0 {
			stroke = "#e67350"
		}
		w(`<rect x="%d" y="356" width="190" height="96" rx="8" fill="#1a1713" stroke="%s" stroke-width="2"/>`, x, stroke)
		w(`<text x="%d" y="388" font-family="%s" font-size="22" font-weight="700" fill="#ece6da">%s</text>`, x+14, mono, clean(p.Name, 14))
		cmd := strings.Join(p.Cmdline, " ")
		w(`<text x="%d" y="414" font-family="%s" font-size="14" fill="#a89f90">%s</text>`, x+14, mono, clean(cmd, 20))
		w(`<text x="%d" y="436" font-family="%s" font-size="13" fill="#7d7468">pid %d</text>`, x+14, mono, p.PID)
		if i < len(chain)-1 {
			w(`<path d="M%d 404 h28 m-8 -7 l8 7 l-8 7" fill="none" stroke="#9fc2d8" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>`, x+196)
		}
	}
	if len(chain) == 0 {
		w(`<text x="60" y="410" font-family="%s" font-size="20" fill="#7d7468">process chain unavailable</text>`, mono)
	}

	// summary
	sum := c.Summary
	if sum == "" {
		sum = "a process read a decoy credential"
	}
	w(`<text x="60" y="500" font-family="%s" font-size="22" fill="#ece6da">%s</text>`, sans, clean(sum, 80))
	if c.Package != "" {
		w(`<text x="60" y="530" font-family="%s" font-size="18" fill="#e67350">via %s</text>`, mono, clean(c.Package, 80))
	}

	// footer
	ts := c.Time.UTC().Format("2006-01-02 15:04:05 UTC")
	w(`<text x="60" y="582" font-family="%s" font-size="16" fill="#a89f90">%s</text>`, mono, esc(ts))
	w(`<text x="330" y="582" font-family="%s" font-size="16" fill="#a89f90">catch %s  #%s</text>`, mono, esc(trunc(c.ID, 24)), esc(shortHash(c.Hash)))
	w(`<text x="1140" y="582" text-anchor="end" font-family="%s" font-size="18" fill="#9fc2d8">paddock - openpaddock.dev</text>`, sans)
	w(`</svg>`)
	return b.String()
}

// HTML returns a minimal standalone page embedding the card.
func HTML(c event.Catch, o Options) string {
	title := "Paddock caught card " + c.ID
	if o.Redact {
		title = Redact(title, o)
	}
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>` + html.EscapeString(title) + `</title>
<style>
body{margin:0;background:#0b0a09;color:#ece6da;font-family:Inter,'Segoe UI',Helvetica,Arial,sans-serif;display:flex;flex-direction:column;align-items:center;padding:24px 16px;gap:16px}
svg{width:100%;max-width:1200px;height:auto}
p{max-width:720px;color:#a89f90;text-align:center;line-height:1.5}
</style></head><body>
` + SVG(c, o) + `
<p>Share responsibly: confirm before naming a package publicly. A decoy read shows that a process touched a fake credential, not who wrote it.</p>
</body></html>
`
}
