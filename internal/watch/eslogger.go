package watch

import (
	"encoding/json"
	"strconv"
)

// parseESLoggerLine extracts (file path, pid) from one line of `eslogger open`
// output. It is deliberately tolerant: the schema has shifted between macOS
// releases, so it looks in several known places and ignores unknown fields.
//
//	{"event":{"open":{"file":{"path":"/Users/a/.ssh/id_rsa"}}},
//	 "process":{"audit_token":{"pid":123},"executable":{"path":"/usr/bin/cat"}}}
func parseESLoggerLine(line []byte) (path string, pid int, ok bool) {
	var root map[string]any
	if err := json.Unmarshal(line, &root); err != nil {
		return "", 0, false
	}
	open := dig(root, "event", "open")
	if open == nil {
		open = dig(root, "open")
	}
	if open == nil {
		return "", 0, false
	}
	for _, p := range [][]string{{"file", "path"}, {"target", "path"}, {"path"}} {
		if s, isStr := digAny(open, p...).(string); isStr && s != "" {
			path = s
			break
		}
	}
	if path == "" {
		return "", 0, false
	}
	proc := dig(root, "process")
	if proc == nil {
		return path, 0, true
	}
	for _, p := range [][]string{{"audit_token", "pid"}, {"pid"}} {
		if n, good := toInt(digAny(proc, p...)); good {
			return path, n, true
		}
	}
	return path, 0, true
}

func dig(m map[string]any, keys ...string) map[string]any {
	v, _ := digAny(m, keys...).(map[string]any)
	return v
}

func digAny(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func toInt(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case string:
		n, err := strconv.Atoi(x)
		return n, err == nil
	}
	return 0, false
}
