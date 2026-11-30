package daemon

import "testing"

func TestDashboardRefusesPublicBind(t *testing.T) {
	if err := ServeDashboard(t.Context(), DashOptions{Addr: "0.0.0.0:0"}, nil); err == nil {
		t.Fatal("must refuse non-loopback")
	}
}
