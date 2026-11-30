package daemon

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/brandongraff-dev/paddock/internal/store"
)

func TestDashboardAuth(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := DashOptions{Token: "sekret", Store: st}.handler()
	get := func(path, host, hdr string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = host
		if hdr != "" {
			r.Header.Set("X-Paddock-Token", hdr)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := get("/api/catches", "127.0.0.1:7878", ""); c != http.StatusUnauthorized {
		t.Errorf("no token: %d", c)
	}
	if c := get("/api/catches?token=nope", "127.0.0.1:7878", ""); c != http.StatusUnauthorized {
		t.Errorf("bad token: %d", c)
	}
	if c := get("/api/catches", "127.0.0.1:7878", "sekret"); c != 200 {
		t.Errorf("header token: %d", c)
	}
	if c := get("/?token=sekret", "localhost:7878", ""); c != 200 {
		t.Errorf("query token: %d", c)
	}
	if c := get("/?token=sekret", "evil.example:7878", ""); c != http.StatusForbidden {
		t.Errorf("rebinding host must be refused: %d", c)
	}
	if c := get("/healthz", "127.0.0.1:7878", ""); c != 200 {
		t.Errorf("healthz: %d", c)
	}
}

func TestDashboardRefusesPublicBind(t *testing.T) {
	if err := ServeDashboard(t.Context(), DashOptions{Addr: "0.0.0.0:0"}, nil); err == nil {
		t.Fatal("must refuse non-loopback")
	}
}
