package attrib

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// maxPkgLen caps the package-manager command line stored in a catch.
const maxPkgLen = 120

var installers = map[string]bool{
	"npm": true, "npx": true, "pnpm": true, "pnpx": true, "yarn": true, "bun": true, "bunx": true,
	"pip": true, "pipx": true, "uv": true, "uvx": true, "poetry": true,
	"cargo": true, "gem": true, "composer": true, "brew": true,
	"apt": true, "apt-get": true, "dpkg": true, "yum": true, "dnf": true,
	"winget": true, "msiexec": true, "setup": true,
}

// jsManagers run user scripts too; "npm run dev" is not an install.
var jsManagers = map[string]bool{"npm": true, "pnpm": true, "yarn": true, "bun": true}

var scriptSubcmds = map[string]bool{
	"run": true, "run-script": true, "start": true, "test": true, "dev": true, "watch": true,
}

var agents = map[string]bool{
	"claude": true, "cursor": true, "copilot": true, "codex": true, "aider": true,
	"windsurf": true, "gemini": true, "goose": true, "cline": true, "opencode": true,
}

var interpreters = map[string]bool{
	"node": true, "nodejs": true, "deno": true, "bun": true, "ruby": true, "perl": true,
	"python": true, "python3": true, "sh": true, "bash": true, "zsh": true,
}

var pipRe = regexp.MustCompile(`^pip[0-9.]*$`)
var pyRe = regexp.MustCompile(`^python[0-9.]*$`)

var tmpMarkers = []string{
	"/tmp/", "/var/tmp/", "/dev/shm/", "/.cache/", "/appdata/local/temp/",
	"/private/var/folders/", "/windows/temp/",
}

// Classify rates a catch by parentage. chain[0] is the reader.
// High: launched by an installer, a node_modules install script, an
// odd location (tmp, cache) or with no known parent. Medium: an AI agent
// or MCP server. Low: a tool run from a shell.
func Classify(chain []event.Proc) (severity string, pkg string) {
	if len(chain) == 0 {
		return event.SevHigh, ""
	}
	high, medium := false, false
	for _, p := range chain {
		if cmd := installerCmd(p); cmd != "" {
			high = true
			if pkg == "" {
				pkg = cmd
			}
		}
		if isNodeModulesInstall(p) || inOddPlace(p) {
			high = true
		}
		if isAgent(p) {
			medium = true
		}
	}
	if len(chain) == 1 {
		high = true // nothing known above it
	}
	switch {
	case high:
		return event.SevHigh, pkg
	case medium:
		return event.SevMedium, pkg
	}
	return event.SevLow, pkg
}

// Summarize writes the factual one-liner for a catch.
func Summarize(decoyKind string, chain []event.Proc) string {
	who := "an unknown process"
	if len(chain) > 0 {
		who = displayName(chain[0])
	}
	s := who + " read " + decoyPhrase(decoyKind)
	if _, pkg := Classify(chain); pkg != "" {
		s += " via " + pkg
	}
	if len(chain) > 1 {
		names := make([]string, 0, len(chain))
		for i := len(chain) - 1; i >= 0; i-- {
			names = append(names, displayName(chain[i]))
		}
		s += " (" + strings.Join(names, " > ") + ")"
	}
	return s
}

func decoyPhrase(kind string) string {
	switch kind {
	case event.KindSSH:
		return "a decoy SSH key"
	case event.KindAWS:
		return "decoy cloud credentials"
	case event.KindKube:
		return "a decoy kubeconfig"
	case event.KindEnv:
		return "a decoy .env file"
	case event.KindWallet:
		return "a decoy wallet file"
	case event.KindRecovery:
		return "decoy recovery codes"
	}
	return "a decoy credential"
}

// baseName lowercases and strips directory and Windows executable suffixes.
func baseName(s string) string {
	s = strings.ReplaceAll(s, `\`, "/")
	s = strings.ToLower(filepath.Base(s))
	for _, suf := range []string{".exe", ".cmd", ".bat", ".js", ".mjs", ".cjs"} {
		s = strings.TrimSuffix(s, suf)
	}
	return strings.TrimSuffix(s, "-cli")
}

func displayName(p event.Proc) string {
	if p.Name != "" {
		return strings.TrimSuffix(p.Name, ".exe")
	}
	if p.Exe != "" {
		return baseName(p.Exe)
	}
	return "pid " + itoa(p.PID)
}

// toolNames returns the names a process answers to: its own, plus the
// script it runs when it is a bare interpreter (node /usr/bin/npm ...).
func toolNames(p event.Proc) []string {
	n := baseName(p.Name)
	if n == "" {
		n = baseName(p.Exe)
	}
	names := []string{n}
	if pyRe.MatchString(n) || interpreters[n] {
		for i := 1; i < len(p.Cmdline); i++ {
			a := p.Cmdline[i]
			if a == "-m" && i+1 < len(p.Cmdline) { // python -m pip
				names = append(names, baseName(p.Cmdline[i+1]))
				break
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			names = append(names, baseName(a))
			break
		}
	}
	return names
}

// argsAfter returns the cmdline arguments after the element naming tool.
func argsAfter(p event.Proc, tool string) []string {
	for i, a := range p.Cmdline {
		if baseName(a) == tool || (a == "-m" && i+1 < len(p.Cmdline) && baseName(p.Cmdline[i+1]) == tool) {
			if a == "-m" {
				i++
			}
			return p.Cmdline[i+1:]
		}
	}
	if len(p.Cmdline) > 1 {
		return p.Cmdline[1:]
	}
	return nil
}

// installerCmd returns "npm install foo" style text if p is a package manager.
func installerCmd(p event.Proc) string {
	for _, n := range toolNames(p) {
		isPip := pipRe.MatchString(n)
		switch {
		case installers[n], isPip, n == "go":
		default:
			continue
		}
		args := argsAfter(p, n)
		sub := firstNonFlag(args)
		if n == "go" && sub != "install" && sub != "get" {
			continue
		}
		if jsManagers[n] && scriptSubcmds[sub] {
			continue
		}
		if isPip {
			n = "pip"
		}
		cmd := strings.TrimSpace(n + " " + strings.Join(args, " "))
		if len(cmd) > maxPkgLen {
			cmd = cmd[:maxPkgLen-1] + "…"
		}
		return cmd
	}
	return ""
}

func firstNonFlag(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func isNodeModulesInstall(p event.Proc) bool {
	line := strings.ToLower(strings.ReplaceAll(strings.Join(p.Cmdline, " "), `\`, "/"))
	return strings.Contains(line, "node_modules") && strings.Contains(line, "install")
}

func inOddPlace(p event.Proc) bool {
	loc := p.Exe
	if loc == "" && len(p.Cmdline) > 0 {
		loc = p.Cmdline[0]
	}
	loc = strings.ToLower(strings.ReplaceAll(loc, `\`, "/"))
	for _, m := range tmpMarkers {
		if strings.Contains(loc, m) {
			return true
		}
	}
	return false
}

func isAgent(p event.Proc) bool {
	for _, n := range toolNames(p) {
		if agents[n] {
			return true
		}
	}
	if n := baseName(p.Name); n == "node" || n == "nodejs" || n == "deno" || n == "bun" || n == "python" || n == "python3" {
		for _, a := range p.Cmdline[min(1, len(p.Cmdline)):] {
			if strings.Contains(strings.ToLower(a), "mcp") {
				return true
			}
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
