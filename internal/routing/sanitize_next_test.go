package routing

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func sanitizeNextTestConfig(prefix string) Config {
	return Config{
		PathPrefix:           prefix,
		MonitorBase:          prefix + "/monitor",
		VendorBase:           prefix + "/monitor",
		LoginPath:            prefix + "/login",
		SettingsPasswordPath: prefix + "/settings/password",
		Settings2FAPath:      prefix + "/settings/2fa",
		Settings2FAResetPath: prefix + "/settings/2fa-reset",
		AdminAuditLogPath:    prefix + "/admin/audit-log",
		AdminUnlockPath:      prefix + "/admin/unlock",
		MonitorAPIBase:       prefix + "/api/monitor",
	}
}

// redirectLocation returns the Location header net/http.Redirect writes for next.
func redirectLocation(t *testing.T, next string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://host-1.example.com/login", nil)
	http.Redirect(rec, req, next, http.StatusFound)
	return rec.Header().Get("Location")
}

func TestSanitizeNextKeepsRedirectOnSameOrigin(t *testing.T) {
	for _, prefix := range []string{"", "/heartdesk"} {
		c := sanitizeNextTestConfig(prefix)
		home := c.MonitorHome()
		cases := []struct {
			name string
			raw  string
			want string
		}{
			{"dot-dot then backslash", prefix + "/monitor/../\\evil.example", home},
			{"dot-dot then encoded backslash", prefix + "/monitor/../%5Cevil.example", home},
			{"backslash inside a segment", prefix + "/monitor/..\\evil.example", home},
			{"dot-dot then tab then slash", prefix + "/monitor/../\t/evil.example", home},
			{"encoded tab", prefix + "/monitor/../%09/evil.example", home},
			{"newline", prefix + "/monitor/\n/x", home},
			{"dot-dot out of the allowed prefix", prefix + "/monitor/../../evil.example", home},
			{"dot-dot to the login page", prefix + "/monitor/.." + "/login", home},
			{"backslash in the query", prefix + "/monitor/?q=\\x", home},
			{"monitor home", prefix + "/monitor/", prefix + "/monitor/"},
			{"monitor with query", prefix + "/monitor/?tab=ip", prefix + "/monitor/?tab=ip"},
			{"settings page", prefix + "/settings/2fa", prefix + "/settings/2fa"},
			{"dot-dot inside the allowed prefix is cleaned", prefix + "/monitor/a/../b", prefix + "/monitor/b"},
			{"double slash", "//evil.example", home},
			{"scheme", "https://evil.example/", home},
		}
		for _, tc := range cases {
			got := c.SanitizeNext(tc.raw)
			if got != tc.want {
				t.Errorf("prefix=%q %s: SanitizeNext(%q) = %q, want %q", prefix, tc.name, tc.raw, got, tc.want)
			}
			loc := redirectLocation(t, got)
			if loc != got {
				t.Errorf("prefix=%q %s: http.Redirect changed %q to %q", prefix, tc.name, got, loc)
			}
			if strings.HasPrefix(loc, "//") || strings.HasPrefix(loc, "/\\") || strings.ContainsAny(loc, "\\\t\r\n") {
				t.Errorf("prefix=%q %s: Location %q can leave the origin", prefix, tc.name, loc)
			}
		}
	}
}
