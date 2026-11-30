package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/brandongraff-dev/paddock/internal/card"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
)

const webhookTimeout = 5 * time.Second

// Webhook posts a factual, redacted message about c to a Discord, Slack or
// generic JSON webhook, chosen by URL. https only (plain http is allowed for
// localhost). Errors never contain the URL.
func Webhook(rawURL string, c event.Catch) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("notify: webhook url is not valid")
	}
	if err := checkScheme(u); err != nil {
		return err
	}
	return postWebhook(u, flavourOf(u), c)
}

const (
	flavDiscord = "discord"
	flavSlack   = "slack"
	flavGeneric = "generic"
)

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func checkScheme(u *url.URL) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
	}
	return errors.New("notify: webhook must use https (http is only allowed for localhost)")
}

func flavourOf(u *url.URL) string {
	h := strings.ToLower(u.Hostname())
	switch {
	case (h == "discord.com" || h == "discordapp.com" || strings.HasSuffix(h, ".discord.com")) && strings.HasPrefix(u.Path, "/api/webhooks"):
		return flavDiscord
	case h == "hooks.slack.com":
		return flavSlack
	case isLoopback(h) && strings.HasPrefix(u.Path, "/api/webhooks"): // local testing
		return flavDiscord
	case isLoopback(h) && strings.HasPrefix(u.Path, "/services/"):
		return flavSlack
	}
	return flavGeneric
}

func postWebhook(u *url.URL, flavour string, c event.Catch) error {
	text := webhookText(c)
	var payload any
	switch flavour {
	case flavDiscord:
		if len(text) > 1900 {
			text = text[:1900]
		}
		payload = map[string]string{"username": "Paddock", "content": text}
	case flavSlack:
		payload = map[string]string{"text": text}
	default:
		payload = map[string]any{"text": text, "source": "paddock", "catch": redactedCatch(c)}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, u.String(), bytes.NewReader(b))
	if err != nil {
		return errors.New("notify: could not build webhook request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "paddock")
	client := &http.Client{
		Timeout:       webhookTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // url.Error embeds the URL; drop it
			err = ue.Err
		}
		return fmt.Errorf("notify: webhook delivery failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("notify: webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func webhookText(c event.Catch) string {
	r := newRedactor(c)
	var b strings.Builder
	if c.Simulated {
		b.WriteString("(drill: this was paddock test) ")
	}
	sev := strings.ToUpper(clean(c.Severity, 10))
	if sev == "" {
		sev = "LOW"
	}
	b.WriteString("Paddock [" + sev + "]: ")
	if c.Summary != "" {
		b.WriteString(r.apply(clean(c.Summary, 300)))
	} else {
		b.WriteString("a process read a decoy credential")
	}
	fmt.Fprintf(&b, "\nDecoy: %s (%s)", r.apply(clean(c.DecoyPath, 200)), clean(c.DecoyKind, 20))
	if len(c.Chain) > 0 {
		b.WriteString("\nChain: " + r.apply(chainString(c.Chain)))
	}
	fmt.Fprintf(&b, "\nTime: %s\nCatch: %s", c.Time.UTC().Format(time.RFC3339), clean(c.ID, 64))
	return b.String()
}

func chainString(chain []event.Proc) string {
	parts := make([]string, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		parts = append(parts, procLabel(chain[i]))
	}
	return strings.Join(parts, " > ")
}

func redactedCatch(c event.Catch) map[string]any {
	r := newRedactor(c)
	chain := make([]string, 0, len(c.Chain))
	for i := len(c.Chain) - 1; i >= 0; i-- {
		chain = append(chain, r.apply(procLabel(c.Chain[i])))
	}
	return map[string]any{
		"id":         clean(c.ID, 64),
		"time":       c.Time.UTC().Format(time.RFC3339),
		"severity":   clean(c.Severity, 10),
		"decoy_kind": clean(c.DecoyKind, 20),
		"decoy_path": r.apply(clean(c.DecoyPath, 200)),
		"chain":      chain,
		"summary":    r.apply(clean(c.Summary, 300)),
		"simulated":  c.Simulated,
	}
}

// redactor strips the home path, usernames and hostname from text.
type redactor struct{ pairs [][2]string }

func newRedactor(c event.Catch) redactor {
	var r redactor
	if h := config.UserHome(); len(h) > 1 && h != "." {
		r.pairs = append(r.pairs, [2]string{h, "~"})
	}
	seen := map[string]bool{}
	add := func(s, rep string) {
		if len(s) >= 2 && !seen[s] {
			seen[s] = true
			r.pairs = append(r.pairs, [2]string{s, rep})
		}
	}
	for _, p := range c.Chain {
		add(p.User, "<user>")
	}
	add(os.Getenv("USER"), "<user>")
	add(os.Getenv("USERNAME"), "<user>")
	if h, err := os.Hostname(); err == nil {
		add(h, "<host>")
	}
	return r
}

func (r redactor) apply(s string) string {
	for _, p := range r.pairs {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	return card.Redact(s, card.Options{}) // token-shaped strings in command lines
}

func parseURL(s string) (*url.URL, error) { return url.Parse(s) }
