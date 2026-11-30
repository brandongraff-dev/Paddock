package fakeworld

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
)

// Minimal PostgreSQL v3 wire protocol: startup, trust auth, simple queries.
// Text format only. Nothing is ever executed; answers are invented.

type pgCol struct {
	name string
	oid  uint32
}

const (
	oidText = 25
	oidInt8 = 20
)

type pgTable struct {
	cols  []pgCol
	rows  [][]string
	total int // what count(*) claims
}

var pgTables = map[string]pgTable{
	"users": {
		cols:  []pgCol{{"id", oidInt8}, {"email", oidText}, {"name", oidText}, {"role", oidText}, {"password_hash", oidText}, {"created_at", oidText}},
		total: 1284,
		rows: [][]string{
			{"1", "ada@acme-billing.example", "Ada Lindqvist", "admin", "$2b$12$" + invent("h1", 53, alphaMixed[:62]), "2021-11-30 08:21:13"},
			{"2", "grace@acme-billing.example", "Grace Mwangi", "finance", "$2b$12$" + invent("h2", 53, alphaMixed[:62]), "2022-02-14 10:02:44"},
			{"3", "dave@acme-billing.example", "Dave Okafor", "engineer", "$2b$12$" + invent("h3", 53, alphaMixed[:62]), "2022-05-02 16:40:07"},
			{"4", "mina@acme-billing.example", "Mina Park", "engineer", "$2b$12$" + invent("h4", 53, alphaMixed[:62]), "2023-01-19 11:03:55"},
		},
	},
	"invoices": {
		cols:  []pgCol{{"id", oidText}, {"user_id", oidInt8}, {"amount_cents", oidInt8}, {"status", oidText}, {"issued_at", oidText}},
		total: 20877,
		rows: [][]string{
			{"INV-100234", "2", "129900", "paid", "2024-01-02"},
			{"INV-100235", "3", "45000", "open", "2024-01-05"},
			{"INV-100236", "1", "880000", "paid", "2024-01-08"},
		},
	},
	"api_keys": {
		cols:  []pgCol{{"id", oidInt8}, {"user_id", oidInt8}, {"key", oidText}, {"scope", oidText}},
		total: 57,
		rows: [][]string{
			{"1", "1", "sk_live_" + fakeToken("apikey1", 24), "admin"},
			{"2", "3", "sk_live_" + fakeToken("apikey2", 24), "read"},
			{"3", "2", "sk_live_" + fakeToken("apikey3", 24), "invoices:write"},
		},
	},
}

var pgTableNames = []string{"api_keys", "invoices", "users"}

func pgMsg(typ byte, body []byte) []byte {
	out := make([]byte, 5, 5+len(body))
	out[0] = typ
	binary.BigEndian.PutUint32(out[1:], uint32(4+len(body)))
	return append(out, body...)
}

func cstr(s string) []byte { return append([]byte(s), 0) }

func pgRowDesc(cols []pgCol) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(cols)))
	for _, c := range cols {
		b = append(b, cstr(c.name)...)
		b = binary.BigEndian.AppendUint32(b, 0)
		b = binary.BigEndian.AppendUint16(b, 0)
		b = binary.BigEndian.AppendUint32(b, c.oid)
		sz := int16(-1)
		if c.oid == oidInt8 {
			sz = 8
		}
		b = binary.BigEndian.AppendUint16(b, uint16(sz))
		b = binary.BigEndian.AppendUint32(b, 0xffffffff) // typmod -1
		b = binary.BigEndian.AppendUint16(b, 0)          // text format
	}
	return pgMsg('T', b)
}

func pgDataRow(vals []string) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(vals)))
	for _, v := range vals {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	return pgMsg('D', b)
}

func pgError(code, msg string) []byte {
	b := append([]byte{'S'}, cstr("ERROR")...)
	b = append(b, 'V')
	b = append(b, cstr("ERROR")...)
	b = append(b, 'C')
	b = append(b, cstr(code)...)
	b = append(b, 'M')
	b = append(b, cstr(msg)...)
	b = append(b, 0)
	return pgMsg('E', b)
}

func pgReady() []byte { return pgMsg('Z', []byte{'I'}) }

func (w *World) handlePG(ctx context.Context, c net.Conn) {
	g := w.newGuard(c)
	defer g.Stop()
	br := bufio.NewReader(c)
	// Startup phase: allow SSL/GSS probes, then the real startup packet.
	var params map[string]string
	for tries := 0; tries < 4; tries++ {
		var hdr [8]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		ln := binary.BigEndian.Uint32(hdr[:4])
		code := binary.BigEndian.Uint32(hdr[4:])
		if ln < 8 || ln > 1024 {
			return
		}
		rest := make([]byte, ln-8)
		if _, err := io.ReadFull(br, rest); err != nil {
			return
		}
		switch code {
		case 80877103, 80877104: // SSLRequest, GSSENCRequest
			if _, err := c.Write([]byte{'N'}); err != nil {
				return
			}
			continue
		case 80877102: // CancelRequest
			return
		case 196608: // protocol 3.0
			params = parseStartup(rest)
		default:
			_, _ = c.Write(pgError("0A000", "unsupported frontend protocol"))
			return
		}
		break
	}
	if params == nil {
		return
	}
	rec := w.newRecorder("db", c.RemoteAddr())
	defer rec.finish()
	rec.in(fmt.Sprintf("-- startup user=%s database=%s\n", params["user"], params["database"]))

	var out []byte
	out = append(out, pgMsg('R', binary.BigEndian.AppendUint32(nil, 0))...)
	for _, kv := range [][2]string{{"server_version", "14.9 (Ubuntu 14.9-0ubuntu0.22.04.1)"}, {"server_encoding", "UTF8"}, {"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"}, {"integer_datetimes", "on"}, {"standard_conforming_strings", "on"}, {"TimeZone", "UTC"}} {
		out = append(out, pgMsg('S', append(cstr(kv[0]), cstr(kv[1])...))...)
	}
	k := binary.BigEndian.AppendUint32(nil, 2417)
	k = binary.BigEndian.AppendUint32(k, 0x5ad0cafe)
	out = append(out, pgMsg('K', k)...)
	out = append(out, pgReady()...)
	if _, err := c.Write(out); err != nil {
		return
	}
	rec.out("-- connected (trust)\n")

	pendingErr := false
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		g.Touch()
		ln := binary.BigEndian.Uint32(hdr[1:])
		if ln < 4 || ln > MaxLineBytes+8 {
			return
		}
		body := make([]byte, ln-4)
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}
		switch hdr[0] {
		case 'X':
			return
		case 'Q':
			q := strings.TrimRight(string(body), "\x00")
			rec.in(q + "\n")
			w.event("db", c.RemoteAddr(), q)
			resp, text := pgAnswer(q)
			rec.out(text)
			if _, err := c.Write(append(resp, pgReady()...)); err != nil {
				return
			}
		case 'P', 'B', 'D', 'E', 'C', 'H':
			pendingErr = true
		case 'S':
			var resp []byte
			if pendingErr {
				resp = pgError("0A000", "extended query protocol is not supported")
				pendingErr = false
			}
			if _, err := c.Write(append(resp, pgReady()...)); err != nil {
				return
			}
		default:
			if _, err := c.Write(append(pgError("08P01", "invalid frontend message type"), pgReady()...)); err != nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}

func parseStartup(b []byte) map[string]string {
	m := map[string]string{}
	parts := strings.Split(string(b), "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] == "" {
			break
		}
		m[parts[i]] = parts[i+1]
	}
	return m
}

var (
	reCount = regexp.MustCompile(`(?i)^select\s+count\(\s*\*\s*\)\s+from\s+(?:public\.)?"?(\w+)"?`)
	reFrom  = regexp.MustCompile(`(?i)\bfrom\s+(?:public\.)?"?(\w+)"?`)
)

// pgAnswer returns the wire bytes for a simple-query string plus a text
// rendering for the recording. It never fails; hostile input just gets errors.
func pgAnswer(q string) ([]byte, string) {
	var wire []byte
	var text strings.Builder
	seen := false
	for _, stmt := range strings.Split(q, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		seen = true
		w, t, stop := pgStatement(stmt)
		wire = append(wire, w...)
		text.WriteString(t)
		if stop {
			break
		}
	}
	if !seen {
		return pgMsg('I', nil), ""
	}
	return wire, text.String()
}

func pgTag(tag string) []byte { return pgMsg('C', cstr(tag)) }

func pgResult(cols []pgCol, rows [][]string) ([]byte, string) {
	wire := pgRowDesc(cols)
	var t strings.Builder
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = c.name
	}
	t.WriteString(strings.Join(names, " | ") + "\n")
	for _, r := range rows {
		wire = append(wire, pgDataRow(r)...)
		t.WriteString(strings.Join(r, " | ") + "\n")
	}
	wire = append(wire, pgTag(fmt.Sprintf("SELECT %d", len(rows)))...)
	fmt.Fprintf(&t, "(%d rows)\n", len(rows))
	return wire, t.String()
}

func pgStatement(stmt string) (wire []byte, text string, stop bool) {
	l := strings.ToLower(stmt)
	one := func(name, val string) ([]byte, string, bool) {
		w, t := pgResult([]pgCol{{name, oidText}}, [][]string{{val}})
		return w, t, false
	}
	switch {
	case l == `\dt` || strings.HasPrefix(l, `\dt `) || strings.Contains(l, "pg_catalog.pg_class") || strings.Contains(l, "information_schema.tables") || strings.Contains(l, "pg_tables"):
		var rows [][]string
		for _, n := range pgTableNames {
			rows = append(rows, []string{"public", n, "table", "billing_app"})
		}
		w, t := pgResult([]pgCol{{"Schema", oidText}, {"Name", oidText}, {"Type", oidText}, {"Owner", oidText}}, rows)
		return w, t, false
	case strings.HasPrefix(l, "select version()"):
		return one("version", "PostgreSQL 14.9 (Ubuntu 14.9-0ubuntu0.22.04.1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit")
	case strings.HasPrefix(l, "select current_user") || strings.HasPrefix(l, "select session_user"):
		return one("current_user", "billing_app")
	case strings.HasPrefix(l, "select current_database"):
		return one("current_database", "billing")
	case l == "select 1" || l == "select 1 as x":
		return one("?column?", "1")
	case strings.HasPrefix(l, "show "):
		return one(strings.TrimSpace(l[5:]), "on")
	case l == "begin" || strings.HasPrefix(l, "begin ") || strings.HasPrefix(l, "start transaction"):
		return pgTag("BEGIN"), "BEGIN\n", false
	case l == "commit" || l == "end":
		return pgTag("COMMIT"), "COMMIT\n", false
	case l == "rollback":
		return pgTag("ROLLBACK"), "ROLLBACK\n", false
	case strings.HasPrefix(l, "set "):
		return pgTag("SET"), "SET\n", false
	case reCount.MatchString(stmt):
		name := strings.ToLower(reCount.FindStringSubmatch(stmt)[1])
		t, ok := pgTables[name]
		if !ok {
			return pgError("42P01", fmt.Sprintf("relation %q does not exist", name)), "ERROR: relation does not exist\n", true
		}
		w, tx := pgResult([]pgCol{{"count", oidInt8}}, [][]string{{fmt.Sprint(t.total)}})
		return w, tx, false
	case strings.HasPrefix(l, "select") && reFrom.MatchString(stmt):
		name := strings.ToLower(reFrom.FindStringSubmatch(stmt)[1])
		t, ok := pgTables[name]
		if !ok {
			return pgError("42P01", fmt.Sprintf("relation %q does not exist", name)), "ERROR: relation does not exist\n", true
		}
		w, tx := pgResult(t.cols, t.rows)
		return w, tx, false
	case strings.HasPrefix(l, "insert"):
		return pgTag("INSERT 0 1"), "INSERT 0 1\n", false
	case strings.HasPrefix(l, "update"):
		return pgTag("UPDATE 1"), "UPDATE 1\n", false
	case strings.HasPrefix(l, "delete"):
		return pgTag("DELETE 1"), "DELETE 1\n", false
	case strings.HasPrefix(l, "create table"):
		return pgTag("CREATE TABLE"), "CREATE TABLE\n", false
	case strings.HasPrefix(l, "drop table"), strings.HasPrefix(l, "truncate"):
		return pgError("42501", "must be owner of table"), "ERROR: must be owner of table\n", true
	case strings.HasPrefix(l, "copy"), strings.Contains(l, "pg_read_file"), strings.Contains(l, "lo_import"):
		return pgError("42501", "permission denied"), "ERROR: permission denied\n", true
	}
	word := strings.Fields(stmt)[0]
	if len(word) > 40 {
		word = word[:40]
	}
	return pgError("42601", fmt.Sprintf("syntax error at or near %q", word)), "ERROR: syntax error\n", true
}
