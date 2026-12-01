//go:build windows

package watch

import (
	"strings"
	"testing"
)

// auditpol must get the subcategory GUID with its braces, as one argument.
// (Passed through PowerShell the braces became a script block, auditpol
// failed, and an elevated guard still ran "Limited".)
func TestAuditpolArgsKeepTheGUIDWhole(t *testing.T) {
	a := auditpolArgs()
	if len(a) != 3 || a[0] != "/set" || a[2] != "/success:enable" {
		t.Fatal(a)
	}
	if a[1] != "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}" {
		t.Fatal(a[1])
	}
	if strings.Contains(ruleExpr, "'Everyone'") || !strings.Contains(ruleExpr, "S-1-1-0") {
		t.Error("the audit rule must name Everyone by SID: the display name is translated on non-English Windows")
	}
}
