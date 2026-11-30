package fakeworld

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func run(t *testing.T, o Options) (*World, func()) {
	t.Helper()
	t.Setenv("PADDOCK_HOME", t.TempDir())
	o.SSHAddr, o.HTTPAddr, o.DBAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	o.HostKeyPath = filepath.Join(t.TempDir(), "hostkey")
	w := New(o)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	select {
	case <-w.Ready():
	case err := <-done:
		t.Fatalf("run: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("not ready")
	}
	return w, func() { cancel(); <-done }
}

func sh(t *testing.T, st *State, in string) string {
	t.Helper()
	st.AddHistory(in)
	return NewScripted().Respond(context.Background(), "ssh", st, in)
}

func TestScriptedState(t *testing.T) {
	st := NewState("deploy")
	if got := sh(t, st, "whoami"); got != "deploy\n" {
		t.Fatalf("whoami=%q", got)
	}
	sh(t, st, "mkdir x; touch x/a.txt")
	if got := sh(t, st, "ls"); !strings.Contains(got, "x") {
		t.Fatalf("ls missing x: %q", got)
	}
	sh(t, st, "cd x")
	if st.Cwd != "/home/deploy/x" {
		t.Fatalf("cwd=%s", st.Cwd)
	}
	if got := sh(t, st, "ls"); strings.TrimSpace(got) != "a.txt" {
		t.Fatalf("ls=%q", got)
	}
	sh(t, st, "echo hello > a.txt")
	if got := sh(t, st, "cat a.txt"); got != "hello\n" {
		t.Fatalf("cat=%q", got)
	}
	sh(t, st, "rm a.txt")
	if got := sh(t, st, "cat a.txt"); !strings.Contains(got, "No such file") {
		t.Fatalf("after rm: %q", got)
	}
	if got := sh(t, st, "history"); !strings.Contains(got, "mkdir x") {
		t.Fatalf("history=%q", got)
	}
	if got := sh(t, st, "foo"); got != "bash: foo: command not found\n" {
		t.Fatalf("unknown=%q", got)
	}
	if !strings.HasPrefix(st.Prompt(), "deploy@billing-prod-01:~/x$") {
		t.Fatalf("prompt=%q", st.Prompt())
	}
}

func TestScriptedFakeSecretsAndPipes(t *testing.T) {
	st := NewState("deploy")
	if got := sh(t, st, "cat ~/.aws/credentials"); !strings.Contains(got, "AKIA") || !strings.Contains(got, "[default]") {
		t.Fatalf("creds=%q", got)
	}
	if got := sh(t, st, "env | grep AWS_ACCESS"); !strings.HasPrefix(got, "AWS_ACCESS_KEY_ID=AKIA") {
		t.Fatalf("env|grep=%q", got)
	}
	if got := sh(t, st, "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/"); !strings.Contains(got, "role") {
		t.Fatalf("imds=%q", got)
	}
	if got := sh(t, st, "sudo ls"); !strings.Contains(got, "incorrect password") {
		t.Fatalf("sudo=%q", got)
	}
	if got := sh(t, st, "rm -rf /"); !strings.Contains(got, "dangerous") {
		t.Fatalf("rm=%q", got)
	}
	// hostile-ish input must not panic
	for _, in := range []string{"", ">", "echo >", "'unterminated", "$(", "| |", "cat /../../../etc/passwd", strings.Repeat("a", 10000)} {
		sh(t, st, in)
	}
	if got := sh(t, st, "aws sts get-caller-identity"); !strings.Contains(got, inventedAccount) {
		t.Fatalf("aws=%q", got)
	}
}

func TestBindRejection(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", ":0", "192.168.1.5:22", "[::]:0", "example.com:80"} {
		if CheckLoopback(a) == nil {
			t.Errorf("%s accepted", a)
		}
	}
	for _, a := range []string{"127.0.0.1:0", "localhost:0", "[::1]:0"} {
		if err := CheckLoopback(a); err != nil {
			t.Errorf("%s rejected: %v", a, err)
		}
	}
	w := New(Options{SSHAddr: "0.0.0.0:0", HTTPAddr: "127.0.0.1:0", DBAddr: "127.0.0.1:0"})
	if err := w.Run(context.Background()); err == nil {
		t.Fatal("Run accepted non-loopback bind")
	}
}

func TestSSHEndToEnd(t *testing.T) {
	var mu sync.Mutex
	var sessions []event.Session
	var lines []string
	w, stop := run(t, Options{
		OnSession: func(s event.Session) { mu.Lock(); sessions = append(sessions, s); mu.Unlock() },
		OnEvent:   func(svc, remote, line string) { mu.Lock(); lines = append(lines, line); mu.Unlock() },
	})
	defer stop()
	cfg := &ssh.ClientConfig{User: "mallory", Auth: []ssh.AuthMethod{ssh.Password("hunter2")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}
	cl, err := ssh.Dial("tcp", w.Addrs()["ssh"], cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	// exec
	s1, _ := cl.NewSession()
	out, err := s1.Output("whoami")
	if err != nil || string(out) != "mallory\n" {
		t.Fatalf("exec out=%q err=%v", out, err)
	}
	s1.Close()

	// interactive shell
	s2, _ := cl.NewSession()
	if err := s2.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, _ := s2.StdinPipe()
	var buf syncBuf
	s2.Stdout = &buf
	if err := s2.Shell(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, &buf, "mallory@billing-prod-01:~$")
	io.WriteString(in, "mkdir loot\r")
	waitFor(t, &buf, "mallory@billing-prod-01:~$ ")
	io.WriteString(in, "ls\r")
	waitFor(t, &buf, "loot")
	io.WriteString(in, "exit\r")
	s2.Wait()
	cl.Close()

	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(sessions)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sessions) < 2 {
		t.Fatalf("sessions=%d", len(sessions))
	}
	last := sessions[len(sessions)-1]
	if last.Service != "ssh" || last.Ended.IsZero() || len(last.Frames) < 4 {
		t.Fatalf("bad session %+v", last)
	}
	if !sessions[0].Ended.IsZero() {
		t.Fatal("start callback should have zero Ended")
	}
	if len(lines) < 3 {
		t.Fatalf("lines=%v", lines)
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func waitFor(t *testing.T, b *syncBuf, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(b.String(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %q in %q", want, b.String())
}

func TestHTTPCloud(t *testing.T) {
	w, stop := run(t, Options{})
	defer stop()
	base := "http://" + w.Addrs()["http"]
	get := func(method, path, body string, hdr map[string]string) (int, string) {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if c, b := get("GET", "/healthz", "", nil); c != 200 || !strings.Contains(b, "ok") {
		t.Fatalf("healthz %d %s", c, b)
	}
	c, b := get("POST", "/", "Action=GetCallerIdentity&Version=2011-06-15", map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if c != 200 || !strings.Contains(b, "<GetCallerIdentityResponse") || !strings.Contains(b, inventedAccount) {
		t.Fatalf("sts %d %s", c, b)
	}
	auth := map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=AKIAX/20240112/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00"}
	c, b = get("GET", "/", "", auth)
	if c != 200 || !strings.Contains(b, "<ListAllMyBucketsResult") || !strings.Contains(b, "acme-billing-prod-backups") {
		t.Fatalf("s3 list %d %s", c, b)
	}
	c, b = get("GET", "/acme-customer-exports?list-type=2", "", auth)
	if c != 200 || !strings.Contains(b, "<ListBucketResult") || !strings.Contains(b, "export-2023-12.csv") {
		t.Fatalf("s3 objs %d %s", c, b)
	}
	if c, _ = get("GET", "/nope-bucket/key", "", auth); c != 404 {
		t.Fatalf("missing bucket %d", c)
	}
	c, b = get("POST", "/", `{}`, map[string]string{"X-Amz-Target": "secretsmanager.ListSecrets"})
	if c != 200 || !strings.Contains(b, "SecretList") {
		t.Fatalf("sm %d %s", c, b)
	}
	c, b = get("GET", "/", "", nil)
	if c != 200 || !strings.Contains(b, "billing-api") {
		t.Fatalf("rest %d %s", c, b)
	}
	if c, _ = get("POST", "/v1/x", strings.Repeat("z", 10000), nil); c == 0 {
		t.Fatal("no response")
	}
}

func pgSend(c net.Conn, typ byte, body []byte) {
	m := make([]byte, 0, 5+len(body))
	if typ != 0 {
		m = append(m, typ)
	}
	m = binary.BigEndian.AppendUint32(m, uint32(4+len(body)))
	m = append(m, body...)
	c.Write(m)
}

// pgRead reads messages until ReadyForQuery and returns the type letters and raw bodies.
func pgRead(t *testing.T, r *bufio.Reader) (types string, bodies [][]byte) {
	t.Helper()
	for {
		typ, err := r.ReadByte()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var l [4]byte
		io.ReadFull(r, l[:])
		body := make([]byte, binary.BigEndian.Uint32(l[:])-4)
		io.ReadFull(r, body)
		types += string(typ)
		bodies = append(bodies, body)
		if typ == 'Z' {
			return
		}
	}
}

func TestPostgresHandshakeAndQueries(t *testing.T) {
	w, stop := run(t, Options{})
	defer stop()
	c, err := net.Dial("tcp", w.Addrs()["db"])
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)

	// SSLRequest -> 'N'
	c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f})
	if b, _ := r.ReadByte(); b != 'N' {
		t.Fatalf("ssl reply %q", b)
	}
	// startup
	params := []byte("user\x00mallory\x00database\x00billing\x00\x00")
	start := binary.BigEndian.AppendUint32(nil, 196608)
	pgSend(c, 0, append(start, params...))
	types, bodies := pgRead(t, r)
	if types[0] != 'R' || binary.BigEndian.Uint32(bodies[0]) != 0 || !strings.HasSuffix(types, "KZ") {
		t.Fatalf("startup types=%q", types)
	}
	// select users
	pgSend(c, 'Q', []byte("SELECT * FROM users;\x00"))
	types, bodies = pgRead(t, r)
	if !strings.HasPrefix(types, "TDDDD") || !strings.HasSuffix(types, "CZ") || !bytes.Contains(bodies[1], []byte("ada@acme-billing.example")) {
		t.Fatalf("select types=%q", types)
	}
	// \dt-ish
	pgSend(c, 'Q', []byte("SELECT n.nspname FROM pg_catalog.pg_class c\x00"))
	types, bodies = pgRead(t, r)
	if !strings.HasPrefix(types, "TDDD") || !bytes.Contains(bytes.Join(bodies, nil), []byte("invoices")) {
		t.Fatalf("dt types=%q", types)
	}
	// error
	pgSend(c, 'Q', []byte("FROBNICATE\x00"))
	types, _ = pgRead(t, r)
	if types != "EZ" {
		t.Fatalf("err types=%q", types)
	}
	pgSend(c, 'Q', []byte("select * from nope\x00"))
	if types, _ = pgRead(t, r); types != "EZ" {
		t.Fatalf("missing table types=%q", types)
	}
	pgSend(c, 'Q', []byte("\x00"))
	if types, _ = pgRead(t, r); types != "IZ" {
		t.Fatalf("empty types=%q", types)
	}
	pgSend(c, 'X', nil)
}

func llmServer(t *testing.T, status int, tokens int, text string, hits *int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		*hits++
		if r.Header.Get("x-api-key") != "sk-test" || r.Header.Get("anthropic-version") != "2023-06-01" {
			t.Errorf("bad headers %v", r.Header)
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["max_tokens"] == nil {
			t.Error("max_tokens missing")
		}
		if _, hasTools := body["tools"]; hasTools {
			t.Error("tools must not be sent")
		}
		rw.WriteHeader(status)
		json.NewEncoder(rw).Encode(map[string]any{"content": []map[string]string{{"type": "text", "text": text}}, "usage": map[string]int{"output_tokens": tokens}})
	}))
}

func TestLLMFallbackAndBudget(t *testing.T) {
	hits := 0
	srv := llmServer(t, 200, 1500, "```\ntotal 0\n```", &hits)
	defer srv.Close()
	old := LLMEndpoint
	LLMEndpoint = srv.URL
	defer func() { LLMEndpoint = old }()

	im := NewLLM("anthropic", "sk-test", NewScripted())
	st := NewState("deploy")
	if got := im.Respond(context.Background(), "ssh", st, "ls -la"); got != "total 0\n" {
		t.Fatalf("llm out=%q", got)
	}
	im.Respond(context.Background(), "ssh", st, "ls")
	im.Respond(context.Background(), "ssh", st, "ls") // 4500 >= 4000: budget spent
	if got := im.Respond(context.Background(), "ssh", st, "whoami"); got != "deploy\n" || hits != 3 {
		t.Fatalf("after budget got=%q hits=%d", got, hits)
	}

	// errors fall back
	hits = 0
	bad := llmServer(t, 500, 1, "boom", &hits)
	defer bad.Close()
	LLMEndpoint = bad.URL
	if got := im.Respond(context.Background(), "ssh", NewState("deploy"), "whoami"); got != "deploy\n" {
		t.Fatalf("err fallback=%q", got)
	}
	LLMEndpoint = "http://127.0.0.1:1"
	if got := im.Respond(context.Background(), "ssh", NewState("deploy"), "whoami"); got != "deploy\n" {
		t.Fatalf("conn fallback=%q", got)
	}
	// unsupported provider / empty key -> fallback itself
	if _, ok := NewLLM("other", "k", NewScripted()).(scripted); !ok {
		t.Fatal("expected scripted for unknown provider")
	}
}

func TestExportCast(t *testing.T) {
	s := event.Session{Service: "ssh", Remote: "127.0.0.1:1", Started: time.Unix(1700000000, 0), Frames: []event.Frame{
		{T: 0.1, Dir: "out", Data: "$ "}, {T: 0.5, Dir: "in", Data: "ls\r"}, {T: 0.6, Dir: "out", Data: "a\r\n"},
	}}
	var b bytes.Buffer
	if err := ExportCast(s, &b); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("lines=%d", len(lines))
	}
	var hdr map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &hdr); err != nil || hdr["version"].(float64) != 2 || hdr["timestamp"].(float64) != 1700000000 {
		t.Fatalf("hdr=%v err=%v", hdr, err)
	}
	var ev []any
	json.Unmarshal([]byte(lines[2]), &ev)
	if ev[1] != "i" || ev[2] != "ls\r" || ev[0].(float64) != 0.5 {
		t.Fatalf("ev=%v", ev)
	}
	json.Unmarshal([]byte(lines[3]), &ev)
	if ev[1] != "o" {
		t.Fatalf("ev=%v", ev)
	}
}

func TestRecorderFrameCap(t *testing.T) {
	var got event.Session
	w := New(Options{OnSession: func(s event.Session) { got = s }})
	r := w.newRecorder("ssh", &net.TCPAddr{})
	for i := 0; i < MaxFrames+50; i++ {
		r.in("x")
	}
	r.finish()
	if len(got.Frames) != MaxFrames || got.Ended.IsZero() {
		t.Fatalf("frames=%d", len(got.Frames))
	}
}
