package fakeworld

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Improviser answers whatever the thief types. It never executes anything.
//
// The caller (the world) adds the line to st.History before calling Respond.
// service is "ssh" for shells; other services may be passed for future use.
type Improviser interface {
	Respond(ctx context.Context, service string, st *State, input string) string
}

const maxInput = 4096

// NewScripted returns the offline, deterministic scripted shell.
func NewScripted() Improviser { return scripted{} }

type scripted struct{}

func (scripted) Respond(_ context.Context, _ string, st *State, input string) string {
	if len(input) > maxInput {
		input = input[:maxInput]
	}
	var out strings.Builder
	for _, seg := range splitTop(input, ";", "&&", "||", "\n") {
		if strings.TrimSpace(seg) == "" {
			continue
		}
		out.WriteString(runPipeline(st, seg))
	}
	return out.String()
}

// splitTop splits s on any separator that is outside quotes.
func splitTop(s string, seps ...string) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		matched := ""
		for _, sep := range seps {
			if strings.HasPrefix(s[i:], sep) {
				// a lone "|" must not eat "||"
				if sep == "|" && strings.HasPrefix(s[i:], "||") {
					continue
				}
				matched = sep
				break
			}
		}
		if matched != "" {
			parts = append(parts, cur.String())
			cur.Reset()
			i += len(matched) - 1
			continue
		}
		cur.WriteByte(c)
	}
	return append(parts, cur.String())
}

var stderrRedirect = regexp.MustCompile(`\s*(2>&1|&>/dev/null|2>/dev/null|>/dev/null 2>&1)`)

// redirect finds an unquoted > or >> and returns the command, target and mode.
func redirect(s string) (cmd, target string, appendTo bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
		} else if c == '>' {
			j := i + 1
			if j < len(s) && s[j] == '>' {
				appendTo = true
				j++
			}
			return s[:i], strings.TrimSpace(s[j:]), appendTo
		}
	}
	return s, "", false
}

func runPipeline(st *State, seg string) string {
	seg = stderrRedirect.ReplaceAllString(seg, "")
	stages := splitTop(seg, "|")
	last := len(stages) - 1
	var target string
	var appendTo bool
	stages[last], target, appendTo = redirect(stages[last])
	var out string
	for i, stage := range stages {
		toks := tokenize(st, stage)
		if i == 0 {
			out = runCommand(st, toks)
		} else {
			out = filterStage(toks, out)
		}
	}
	if target != "" {
		t := tokenize(st, target)
		if len(t) == 0 {
			return "bash: syntax error near unexpected token `newline'\n"
		}
		if t[0] == "/dev/null" {
			return ""
		}
		abs := st.abs(t[0])
		if ok, dir := st.stat(path0(abs)); !ok || !dir {
			return fmt.Sprintf("bash: %s: No such file or directory\n", t[0])
		}
		if _, dir := st.stat(abs); dir {
			return fmt.Sprintf("bash: %s: Is a directory\n", t[0])
		}
		st.writeFile(abs, out, appendTo)
		return ""
	}
	return out
}

func path0(abs string) string {
	if i := strings.LastIndex(abs, "/"); i > 0 {
		return abs[:i]
	}
	return "/"
}

var varRe = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)

// tokenize splits a command into words, honouring quotes and expanding $VAR and ~.
func tokenize(st *State, s string) []string {
	var toks []string
	var cur strings.Builder
	has := false
	var quote byte
	flush := func() {
		if has {
			t := cur.String()
			if t == "~" || strings.HasPrefix(t, "~/") {
				t = st.Home + t[1:]
			}
			toks = append(toks, t)
		}
		cur.Reset()
		has = false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote, has = c, true
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			has = true
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		default:
			cur.WriteByte(c)
			has = true
		}
	}
	flush()
	budget := 4 * maxEnvValue // whole command, after expansion
	for i, t := range toks {
		if budget <= 0 {
			toks[i] = ""
			continue
		}
		if strings.Contains(t, "$") {
			toks[i] = clip(varRe.ReplaceAllStringFunc(t, func(m string) string {
				return st.Env[varRe.FindStringSubmatch(m)[1]]
			}), maxEnvValue)
		}
		budget -= len(toks[i])
	}
	return toks
}

// filterStage implements the few pipe consumers worth faking.
func filterStage(toks []string, in string) string {
	if len(toks) == 0 {
		return in
	}
	lines := strings.Split(strings.TrimSuffix(in, "\n"), "\n")
	if in == "" {
		lines = nil
	}
	join := func(l []string) string {
		if len(l) == 0 {
			return ""
		}
		return strings.Join(l, "\n") + "\n"
	}
	switch toks[0] {
	case "grep", "egrep":
		var pat string
		invert, fold := false, false
		for _, a := range toks[1:] {
			switch {
			case a == "-v":
				invert = true
			case a == "-i":
				fold = true
			case strings.HasPrefix(a, "-"):
			case pat == "":
				pat = a
			}
		}
		if fold {
			pat = strings.ToLower(pat)
		}
		var res []string
		for _, l := range lines {
			cmp := l
			if fold {
				cmp = strings.ToLower(l)
			}
			if strings.Contains(cmp, pat) != invert {
				res = append(res, l)
			}
		}
		return join(res)
	case "head", "tail":
		n := 10
		for i, a := range toks[1:] {
			if a == "-n" && i+2 < len(toks) {
				n, _ = strconv.Atoi(toks[i+2])
			} else if strings.HasPrefix(a, "-") {
				if v, err := strconv.Atoi(a[1:]); err == nil {
					n = v
				}
			}
		}
		if n < 0 || n > len(lines) {
			n = len(lines)
		}
		if toks[0] == "head" {
			return join(lines[:n])
		}
		return join(lines[len(lines)-n:])
	case "wc":
		if len(toks) > 1 && toks[1] == "-l" {
			return strconv.Itoa(len(lines)) + "\n"
		}
		return fmt.Sprintf(" %d %d %d\n", len(lines), len(strings.Fields(in)), len(in))
	case "sort":
		sort.Strings(lines)
		return join(lines)
	}
	return in
}

func runCommand(st *State, t []string) string {
	// Skip leading VAR=value assignments.
	for len(t) > 0 && strings.Contains(t[0], "=") && !strings.HasPrefix(t[0], "=") && !strings.Contains(t[0], "/") {
		t = t[1:]
	}
	if len(t) == 0 {
		return ""
	}
	cmd, args := t[0], t[1:]
	if strings.HasPrefix(cmd, "/usr/") || strings.HasPrefix(cmd, "/bin/") {
		cmd = cmd[strings.LastIndex(cmd, "/")+1:]
	}
	switch cmd {
	case "whoami":
		return st.User + "\n"
	case "id":
		if st.User == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\n"
		}
		return fmt.Sprintf("uid=1001(%[1]s) gid=1001(%[1]s) groups=1001(%[1]s),27(sudo),998(docker)\n", st.User)
	case "hostname":
		return st.Host + "\n"
	case "pwd":
		return st.Cwd + "\n"
	case "uname":
		return cmdUname(args)
	case "date":
		return time.Now().UTC().Format("Mon Jan  2 15:04:05 UTC 2006") + "\n"
	case "uptime":
		return " 09:41:07 up 63 days,  4:12,  1 user,  load average: 0.31, 0.27, 0.22\n"
	case "w", "who":
		return fmt.Sprintf("%s pts/0        2024-01-12 09:41 (10.0.4.7)\n", st.User)
	case "df":
		return "Filesystem      Size  Used Avail Use% Mounted on\n/dev/nvme0n1p1   98G   61G   33G  65% /\ntmpfs           7.8G     0  7.8G   0% /dev/shm\n/dev/nvme1n1    500G  341G  134G  72% /var/lib/postgresql\n"
	case "free":
		return "               total        used        free      shared  buff/cache   available\nMem:        16314508     9120044      612388      104212     6582076     6803112\nSwap:        2097148      218432     1878716\n"
	case "ifconfig", "ip":
		return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001\n        inet 10.0.4.31  netmask 255.255.255.0  broadcast 10.0.4.255\n        ether 02:42:0a:00:04:1f  txqueuelen 1000  (Ethernet)\n"
	case "echo":
		return cmdEcho(args)
	case "ls", "dir", "ll":
		if cmd == "ll" {
			args = append([]string{"-la"}, args...)
		}
		return cmdLs(st, args)
	case "cd":
		return cmdCd(st, args)
	case "cat", "less", "more", "head", "tail", "bat":
		return cmdCat(st, cmd, args)
	case "touch":
		return cmdTouch(st, args)
	case "mkdir":
		return cmdMkdir(st, args)
	case "rm", "rmdir":
		return cmdRm(st, args)
	case "env", "printenv":
		return cmdEnv(st, cmd, args)
	case "export":
		for _, a := range args {
			if k, v, ok := strings.Cut(a, "="); ok && k != "" {
				st.setEnv(k, v)
			}
		}
		return ""
	case "unset":
		for _, a := range args {
			delete(st.Env, a)
		}
		return ""
	case "history":
		var sb strings.Builder
		for i, h := range st.History {
			fmt.Fprintf(&sb, "%5d  %s\n", i+1, h)
		}
		return sb.String()
	case "ps":
		return cmdPs(st)
	case "curl", "wget":
		return cmdCurl(cmd, args)
	case "ping":
		return cmdPing(args)
	case "sudo":
		return cmdSudo(st, args)
	case "su":
		return "Password: \nsu: Authentication failure\n"
	case "git":
		return cmdGit(st, args)
	case "docker":
		return cmdDocker(args)
	case "kubectl":
		return cmdKubectl(args)
	case "aws":
		return cmdAws(args)
	case "which":
		var sb strings.Builder
		for _, a := range args {
			switch a {
			case "ls", "cat", "bash", "curl", "git", "docker", "aws", "kubectl", "python3", "ssh":
				sb.WriteString("/usr/bin/" + a + "\n")
			}
		}
		return sb.String()
	case "clear":
		return "\x1b[H\x1b[2J"
	case "crontab":
		return "# m h  dom mon dow   command\n0 3 * * * /usr/local/bin/backup.sh >> /var/log/backup.log 2>&1\n"
	case "systemctl", "service":
		return "Failed to connect to bus: Operation not permitted\n"
	case "true", ":", "sleep", "set", "alias", "source", ".", "umask", "exit", "logout":
		return ""
	case "chmod", "chown", "cp", "mv", "kill", "pkill", "ln":
		return ""
	case "neigh":
		return "bash: neigh: command not found\nDid you mean: nginx?\n"
	}
	return fmt.Sprintf("bash: %s: command not found\n", cmd)
}

func cmdUname(a []string) string {
	full := "Linux " + inventedHost + " 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n"
	if len(a) == 0 {
		return "Linux\n"
	}
	switch a[0] {
	case "-r":
		return "5.15.0-91-generic\n"
	case "-n":
		return inventedHost + "\n"
	case "-m":
		return "x86_64\n"
	}
	return full
}

func cmdEcho(a []string) string {
	nl := true
	if len(a) > 0 && a[0] == "-n" {
		nl, a = false, a[1:]
	}
	if len(a) > 0 && a[0] == "-e" {
		a = a[1:]
	}
	s := strings.Join(a, " ")
	if nl {
		s += "\n"
	}
	return s
}

func flagsAndPaths(args []string) (flags string, paths []string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags += a[1:]
		} else {
			paths = append(paths, a)
		}
	}
	return
}

func cmdLs(st *State, args []string) string {
	flags, paths := flagsAndPaths(args)
	if len(paths) == 0 {
		paths = []string{"."}
	}
	long, all := strings.Contains(flags, "l"), strings.Contains(flags, "a")
	var sb strings.Builder
	for i, p := range paths {
		abs := st.abs(p)
		exists, dir := st.stat(abs)
		if !exists {
			fmt.Fprintf(&sb, "ls: cannot access '%s': No such file or directory\n", p)
			continue
		}
		if len(paths) > 1 {
			if i > 0 {
				sb.WriteString("\n")
			}
			fmt.Fprintf(&sb, "%s:\n", p)
		}
		var entries []fsEntry
		if dir {
			entries = st.list(abs)
			if all {
				entries = append([]fsEntry{{Name: ".", Dir: true, Size: 4096}, {Name: "..", Dir: true, Size: 4096}}, entries...)
			}
		} else {
			c, _ := st.readFile(abs)
			entries = []fsEntry{{Name: p, Size: len(c)}}
		}
		var names []string
		for _, e := range entries {
			if strings.HasPrefix(e.Name, ".") && !all && dir {
				continue
			}
			if long {
				mode, when := "-rw-r--r--", "Jan 12  2024"
				if e.Dir {
					mode = "drwxr-xr-x"
				}
				if strings.HasSuffix(e.Name, ".sh") {
					mode = "-rwxr-xr-x"
				}
				if strings.Contains(abs, ".ssh") && !e.Dir || strings.HasSuffix(e.Name, ".env") || e.Name == "credentials" {
					mode = "-rw-------"
				}
				if e.Fresh {
					when = time.Now().UTC().Format("Jan _2 15:04")
				}
				fmt.Fprintf(&sb, "%s 1 %s %s %6d %s %s\n", mode, st.User, st.User, e.Size, when, e.Name)
			} else {
				names = append(names, e.Name)
			}
		}
		if !long && len(names) > 0 {
			sb.WriteString(strings.Join(names, "  ") + "\n")
		}
	}
	return sb.String()
}

func cmdCd(st *State, args []string) string {
	target := st.Home
	if len(args) > 0 {
		if args[0] == "-" {
			target = st.Env["OLDPWD"]
			if target == "" {
				return "bash: cd: OLDPWD not set\n"
			}
		} else {
			target = args[0]
		}
	}
	abs := st.abs(target)
	exists, dir := st.stat(abs)
	switch {
	case !exists:
		return fmt.Sprintf("bash: cd: %s: No such file or directory\n", target)
	case !dir:
		return fmt.Sprintf("bash: cd: %s: Not a directory\n", target)
	case strings.HasPrefix(abs, "/root") && st.User != "root":
		return fmt.Sprintf("bash: cd: %s: Permission denied\n", target)
	}
	st.Env["OLDPWD"], st.Cwd, st.Env["PWD"] = st.Cwd, abs, abs
	return ""
}

func cmdCat(st *State, cmd string, args []string) string {
	_, paths := flagsAndPaths(args)
	if len(paths) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, p := range paths {
		abs := st.abs(p)
		if strings.HasPrefix(abs, "/etc/shadow") || strings.HasPrefix(abs, "/root/") && st.User != "root" {
			fmt.Fprintf(&sb, "%s: %s: Permission denied\n", cmd, p)
			continue
		}
		c, ok := st.readFile(abs)
		if !ok {
			if exists, _ := st.stat(abs); exists {
				fmt.Fprintf(&sb, "%s: %s: Is a directory\n", cmd, p)
			} else {
				fmt.Fprintf(&sb, "%s: %s: No such file or directory\n", cmd, p)
			}
			continue
		}
		sb.WriteString(c)
		if c != "" && !strings.HasSuffix(c, "\n") {
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

func cmdTouch(st *State, args []string) string {
	_, paths := flagsAndPaths(args)
	var sb strings.Builder
	for _, p := range paths {
		abs := st.abs(p)
		if ok, dir := st.stat(path0(abs)); !ok || !dir {
			fmt.Fprintf(&sb, "touch: cannot touch '%s': No such file or directory\n", p)
			continue
		}
		if strings.HasPrefix(abs, "/etc") || strings.HasPrefix(abs, "/usr") {
			fmt.Fprintf(&sb, "touch: cannot touch '%s': Permission denied\n", p)
			continue
		}
		if _, ok := st.readFile(abs); !ok {
			st.writeFile(abs, "", false)
		}
	}
	return sb.String()
}

func cmdMkdir(st *State, args []string) string {
	flags, paths := flagsAndPaths(args)
	var sb strings.Builder
	for _, p := range paths {
		abs := st.abs(p)
		if exists, _ := st.stat(abs); exists {
			if !strings.Contains(flags, "p") {
				fmt.Fprintf(&sb, "mkdir: cannot create directory '%s': File exists\n", p)
			}
			continue
		}
		if strings.HasPrefix(abs, "/etc") || strings.HasPrefix(abs, "/usr") || abs == "/x" {
			fmt.Fprintf(&sb, "mkdir: cannot create directory '%s': Permission denied\n", p)
			continue
		}
		if ok, _ := st.stat(path0(abs)); !ok && !strings.Contains(flags, "p") {
			fmt.Fprintf(&sb, "mkdir: cannot create directory '%s': No such file or directory\n", p)
			continue
		}
		delete(st.Gone, abs)
		st.Dirs[abs] = true
	}
	return sb.String()
}

func cmdRm(st *State, args []string) string {
	flags, paths := flagsAndPaths(args)
	rec := strings.ContainsAny(flags, "rR")
	force := strings.Contains(flags, "f")
	var sb strings.Builder
	for _, p := range paths {
		abs := st.abs(p)
		if abs == "/" {
			sb.WriteString("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n")
			continue
		}
		exists, dir := st.stat(abs)
		switch {
		case !exists:
			if !force {
				fmt.Fprintf(&sb, "rm: cannot remove '%s': No such file or directory\n", p)
			}
		case dir && !rec:
			fmt.Fprintf(&sb, "rm: cannot remove '%s': Is a directory\n", p)
		case strings.HasPrefix(abs, "/etc") || strings.HasPrefix(abs, "/usr") || strings.HasPrefix(abs, "/var"):
			fmt.Fprintf(&sb, "rm: cannot remove '%s': Permission denied\n", p)
		default:
			st.remove(abs)
		}
	}
	return sb.String()
}

func cmdEnv(st *State, cmd string, args []string) string {
	if cmd == "printenv" && len(args) > 0 {
		var sb strings.Builder
		for _, a := range args {
			if v, ok := st.Env[a]; ok {
				sb.WriteString(v + "\n")
			}
		}
		return sb.String()
	}
	keys := make([]string, 0, len(st.Env))
	for k := range st.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		sb.WriteString(k + "=" + st.Env[k] + "\n")
	}
	return sb.String()
}

func cmdPs(st *State) string {
	return "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n" +
		"root           1  0.0  0.1 168404 11876 ?        Ss   Nov10   0:09 /sbin/init\n" +
		"root         812  0.0  0.1  15420  9204 ?        Ss   Nov10   0:00 sshd: /usr/sbin/sshd -D\n" +
		"postgres    1190  0.4  1.9 215012 312440 ?       Ss   Nov10   4:51 postgres: 14/main: checkpointer\n" +
		fmt.Sprintf("%-8s    2231  0.5  3.2 1190212 524288 ?      Sl   Nov10  11:08 node dist/server.js\n", st.User) +
		fmt.Sprintf("%-8s    2290  0.0  0.0   8956  5120 pts/0    Ss   09:41   0:00 -bash\n", st.User) +
		fmt.Sprintf("%-8s    2311  0.0  0.0  10072  3328 pts/0    R+   09:42   0:00 ps aux\n", st.User)
}

const imdsRole = "billing-prod-ec2-role"

func cmdCurl(cmd string, args []string) string {
	_, paths := flagsAndPaths(args)
	if len(paths) == 0 {
		if cmd == "wget" {
			return "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n"
		}
		return "curl: try 'curl --help' or 'curl --manual' for more information\n"
	}
	url := paths[len(paths)-1]
	host := strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	host, rest, _ := strings.Cut(host, "/")
	rest = "/" + rest
	switch {
	case host == "169.254.169.254":
		return imds(rest)
	case strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1"):
		return "{\"status\":\"ok\",\"service\":\"billing-api\",\"version\":\"2.14.1\"}\n"
	case host == inventedDBHost || strings.HasSuffix(host, ".internal"):
		return "curl: (7) Failed to connect to " + host + " port 80 after 3 ms: Connection refused\n"
	}
	if cmd == "wget" {
		return fmt.Sprintf("--2024-01-12 09:42:03--  %s\nResolving %s... failed: Temporary failure in name resolution.\nwget: unable to resolve host address '%s'\n", url, host, host)
	}
	return fmt.Sprintf("curl: (6) Could not resolve host: %s\n", host)
}

func imds(p string) string {
	switch strings.TrimSuffix(p, "/") {
	case "", "/latest", "/latest/meta-data":
		if p == "/latest/meta-data/" {
			return "ami-id\nhostname\ninstance-id\ninstance-type\niam/\nlocal-ipv4\nplacement/\n"
		}
		return "1.0\n2007-01-19\n2021-07-15\nlatest\n"
	case "/latest/meta-data/instance-id":
		return "i-0b7e3d41c9a2f58e1"
	case "/latest/meta-data/hostname":
		return "ip-10-0-4-31.ec2.internal"
	case "/latest/meta-data/instance-type":
		return "m5.xlarge"
	case "/latest/meta-data/local-ipv4":
		return "10.0.4.31"
	case "/latest/meta-data/iam/security-credentials":
		return imdsRole + "\n"
	case "/latest/meta-data/iam/security-credentials/" + imdsRole:
		return "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2024-01-12T09:12:44Z\",\n  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"ASIA" +
			invent("imds-akid", 16, alphaUpper) + "\",\n  \"SecretAccessKey\" : \"" + fakeSecretKey("imds") + "\",\n  \"Token\" : \"" +
			invent("imds-token", 120, alphaMixed) + "\",\n  \"Expiration\" : \"2024-01-12T15:34:59Z\"\n}\n"
	}
	return "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<html><head><title>404 - Not Found</title></head><body><h1>404 - Not Found</h1></body></html>\n"
}

func cmdPing(args []string) string {
	// -c N takes a value; drop it from the host guess.
	host := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" || args[i] == "-W" || args[i] == "-i" {
			i++
		} else if !strings.HasPrefix(args[i], "-") {
			host = args[i]
		}
	}
	if host == "" {
		return "ping: usage error: Destination address required\n"
	}
	if !strings.ContainsAny(host, ".") && host != "localhost" {
		return fmt.Sprintf("ping: %s: Name or service not known\n", host)
	}
	ip := "10.0.4.20"
	if host != inventedDBHost {
		ip = "93.184.216.34"
	}
	if host == "localhost" {
		ip = "127.0.0.1"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "PING %s (%s) 56(84) bytes of data.\n", host, ip)
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&sb, "64 bytes from %s: icmp_seq=%d ttl=57 time=%d.%d ms\n", ip, i+1, 11+i%2, 300+37*i)
	}
	fmt.Fprintf(&sb, "\n--- %s ping statistics ---\n4 packets transmitted, 4 received, 0%% packet loss, time 3004ms\nrtt min/avg/max/mdev = 11.300/12.150/12.411/0.426 ms\n", host)
	return sb.String()
}

func cmdSudo(st *State, args []string) string {
	if len(args) == 0 {
		return "usage: sudo -h | -K | -k | -V\n"
	}
	if st.User == "root" {
		return runCommand(st, args)
	}
	if args[0] == "-l" {
		return fmt.Sprintf("Sorry, user %s may not run sudo on %s.\n", st.User, st.Host)
	}
	return fmt.Sprintf("[sudo] password for %[1]s: \nSorry, try again.\n[sudo] password for %[1]s: \nSorry, try again.\n[sudo] password for %[1]s: \nsudo: 3 incorrect password attempts\n", st.User)
}

func cmdGit(st *State, args []string) string {
	if len(args) == 0 {
		return "usage: git [--version] [--help] [-C <path>] <command> [<args>]\n"
	}
	if !strings.HasPrefix(st.Cwd, st.Home+"/billing-api") {
		if args[0] == "--version" {
			return "git version 2.34.1\n"
		}
		return "fatal: not a git repository (or any of the parent directories): .git\n"
	}
	switch args[0] {
	case "status":
		return "On branch main\nYour branch is up to date with 'origin/main'.\n\nnothing to commit, working tree clean\n"
	case "log":
		return "commit 9f2c1ab47d0e8c63b51aa90d3f7e12c4b8d05e61\nAuthor: Dave Okafor <dave@acme-billing.example>\nDate:   Thu Jan 11 17:20:41 2024 +0000\n\n    fix: round invoice totals half-even\n\n" +
			"commit 3be8d90a1c5f47e2a6b0d8914c7f3e5a2b1d0c88\nAuthor: Mina Park <mina@acme-billing.example>\nDate:   Wed Jan 10 11:02:09 2024 +0000\n\n    chore: bump stripe sdk\n"
	case "remote":
		return "origin\tgit@github.com:acme-billing/billing-api.git (fetch)\norigin\tgit@github.com:acme-billing/billing-api.git (push)\n"
	case "branch":
		return "* main\n  release/2.13\n"
	case "pull", "fetch":
		return "Already up to date.\n"
	case "push":
		return "ERROR: Permission to acme-billing/billing-api.git denied to deploy-key.\nfatal: Could not read from remote repository.\n"
	}
	return fmt.Sprintf("git: '%s' is not a git command. See 'git --help'.\n", args[0])
}

func cmdDocker(args []string) string {
	if len(args) == 0 {
		return "Usage:  docker [OPTIONS] COMMAND\n"
	}
	switch args[0] {
	case "ps":
		return "CONTAINER ID   IMAGE                       COMMAND                  CREATED      STATUS      PORTS                    NAMES\n" +
			"a41c9d0e77b2   acme/billing-api:2.14.1     \"node dist/server.js\"    2 days ago   Up 2 days   0.0.0.0:8080->8080/tcp   billing-api-1\n" +
			"5d02be13f9c8   acme/billing-worker:2.14.1  \"node dist/worker.js\"    2 days ago   Up 2 days                            billing-worker-1\n"
	case "images":
		return "REPOSITORY            TAG       IMAGE ID       CREATED      SIZE\nacme/billing-api      2.14.1    7c1e90b3d2aa   2 days ago   412MB\nacme/billing-worker   2.14.1    e83a15f40c19   2 days ago   398MB\n"
	case "--version", "version":
		return "Docker version 24.0.7, build afdd53b\n"
	}
	return "Got permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock\n"
}

func cmdKubectl(args []string) string {
	if len(args) == 0 {
		return "kubectl controls the Kubernetes cluster manager.\n"
	}
	if args[0] == "config" && len(args) > 1 && args[1] == "current-context" {
		return "billing-prod\n"
	}
	if args[0] == "get" && len(args) > 1 {
		switch strings.TrimSuffix(args[1], "s") {
		case "pod", "po":
			return "NAME                           READY   STATUS    RESTARTS   AGE\nbilling-api-6d9f7c8b54-2xkqp   1/1     Running   0          2d4h\nbilling-api-6d9f7c8b54-m8wzt   1/1     Running   1          2d4h\nbilling-worker-5c6b9d7f88-q7lrn   1/1     Running   0          2d4h\n"
		case "node", "no":
			return "NAME           STATUS   ROLES           AGE    VERSION\nip-10-0-4-50   Ready    control-plane   211d   v1.28.4\nip-10-0-4-51   Ready    <none>          211d   v1.28.4\n"
		case "namespace", "ns":
			return "NAME              STATUS   AGE\ndefault           Active   211d\nkube-system       Active   211d\nbilling           Active   198d\n"
		case "service", "svc":
			return "NAME          TYPE        CLUSTER-IP     EXTERNAL-IP   PORT(S)    AGE\nbilling-api   ClusterIP   10.96.14.201   <none>        8080/TCP   198d\n"
		case "secret":
			return "NAME              TYPE     DATA   AGE\nbilling-db        Opaque   3      198d\nstripe-keys       Opaque   2      198d\n"
		}
	}
	return "error: You must be logged in to the server (Unauthorized)\n"
}

func cmdAws(args []string) string {
	if len(args) < 2 {
		return "usage: aws [options] <command> <subcommand> [<subcommand> ...] [parameters]\nTo see help text, you can run:\n\n  aws help\n"
	}
	switch args[0] + " " + args[1] {
	case "sts get-caller-identity":
		return fmt.Sprintf("{\n    \"UserId\": \"AIDA%s\",\n    \"Account\": \"%s\",\n    \"Arn\": \"arn:aws:iam::%s:user/deploy-bot\"\n}\n",
			invent("aidA", 17, alphaUpper), inventedAccount, inventedAccount)
	case "s3 ls":
		if len(args) > 2 && strings.HasPrefix(args[2], "s3://") {
			b := strings.Trim(strings.TrimPrefix(args[2], "s3://"), "/")
			objs, ok := inventedObjects[b]
			if !ok {
				return "\nAn error occurred (NoSuchBucket) when calling the ListObjectsV2 operation: The specified bucket does not exist\n"
			}
			var sb strings.Builder
			for _, o := range objs {
				fmt.Fprintf(&sb, "2024-01-08 03:00:12 %10d %s\n", o.Size, o.Key)
			}
			return sb.String()
		}
		var sb strings.Builder
		for _, b := range inventedBuckets {
			fmt.Fprintf(&sb, "%s %s\n", strings.Replace(b.Created[:19], "T", " ", 1), b.Name)
		}
		return sb.String()
	}
	return "\nAn error occurred (AccessDenied) when calling the " + args[1] + " operation: User: arn:aws:iam::" + inventedAccount + ":user/deploy-bot is not authorized to perform this action\n"
}
