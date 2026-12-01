// Package config locates Paddock's home directory and loads user settings.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Config is ~/.paddock/config.json.
type Config struct {
	Ignore        []string  `json:"ignore"`         // process names to ignore (user "allow" list)
	WebhookURL    string    `json:"webhook_url"`    // Slack/Discord webhook, optional
	LearningUntil time.Time `json:"learning_until"` // reads before this are logged quietly
	ListenAddr    string    `json:"listen_addr"`    // dashboard, default 127.0.0.1:7878
	Token         string    `json:"token"`          // per-install dashboard token
	Redact        bool      `json:"redact"`         // redact cards (default true)
	FakeWorld     bool      `json:"fake_world"`     // v2 on/off
	LLMProvider   string    `json:"llm_provider"`   // "", "anthropic"
	LLMKeyEnv     string    `json:"llm_key_env"`    // env var that holds the user's API key
	Quiet         bool      `json:"quiet"`          // no desktop notifications

	// The desktop widget (`paddock widget`).
	WidgetAtLogin bool   `json:"widget_at_login"` // show the widget when you sign in (set by the Windows Setup.exe first run; off elsewhere)
	WidgetCorner  string `json:"widget_corner"`   // br (default), bl, tr or tl
	WidgetTopmost bool   `json:"widget_topmost"`  // keep the widget above other windows (Windows only; best effort)
}

// Home returns the Paddock state directory: $PADDOCK_HOME or ~/.paddock.
func Home() string {
	if h := os.Getenv("PADDOCK_HOME"); h != "" {
		return h
	}
	u, err := os.UserHomeDir()
	if err != nil {
		return ".paddock"
	}
	return filepath.Join(u, ".paddock")
}

// UserHome returns the directory decoys are planted under: $PADDOCK_USERHOME or the user's home.
func UserHome() string {
	if h := os.Getenv("PADDOCK_USERHOME"); h != "" {
		return h
	}
	u, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return u
}

func path() string { return filepath.Join(Home(), "config.json") }

// Default returns a fresh config with a new token.
func Default() Config {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return Config{ListenAddr: "127.0.0.1:7878", Token: hex.EncodeToString(b), Redact: true,
		WidgetCorner: "br", WidgetTopmost: true}
}

// Load reads the config, creating it with defaults on first run.
func Load() (Config, error) {
	b, err := os.ReadFile(path())
	if errors.Is(err, os.ErrNotExist) {
		c := Default()
		c.LearningUntil = time.Now().Add(24 * time.Hour)
		return c, c.Save()
	}
	if err != nil {
		return Config{}, err
	}
	c := Default()
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Save writes the config with 0600 permissions.
func (c Config) Save() error {
	if err := os.MkdirAll(Home(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(path(), b, 0o600)
}

// Default fake-world (v2) addresses. Chosen to avoid clashing with real services.
const (
	DefaultSSHAddr  = "127.0.0.1:2222"
	DefaultHTTPAddr = "127.0.0.1:4566" // LocalStack's well-known port, so cloud CLIs "just work"
	DefaultDBAddr   = "127.0.0.1:15432"
)
