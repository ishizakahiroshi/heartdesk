package monitor

import "testing"

// agent が報告した ip は、IP として読めない値を空にして保存する（画面の属性・JS 文字列へ届けない）。
func TestNormalizeAgentEventSanitizesIP(t *testing.T) {
	rec := agentReportRecord{AgentID: "alpha-vps-main", AgentType: "vps"}
	cases := []struct {
		in   interface{}
		want interface{}
	}{
		{"203.0.113.10", "203.0.113.10"},
		{" 203.0.113.11 ", "203.0.113.11"},
		{"2001:db8::1", "2001:db8::1"},
		{"::ffff:203.0.113.12", "::ffff:203.0.113.12"},
		{"203.0.113.13:8080", "203.0.113.13"},
		{"-", ""},
		{"", ""},
		{"203.0.113.14');x();//", ""},
		{"x\" onmouseover=y z=\"", ""},
		{"fe80::1%eth0", ""},
		{"fe80::1%');x();//", ""},
		{12345, ""},
	}
	for _, tc := range cases {
		ev := map[string]interface{}{"ts": "2026-04-23T10:00:00+09:00", "ip": tc.in, "method": "GET", "path": "/", "status": 200}
		out, _, ok := normalizeAgentEvent(rec, "nginx", ev)
		if !ok {
			t.Fatalf("normalizeAgentEvent(%v) ok=false", tc.in)
		}
		if out["ip"] != tc.want {
			t.Fatalf("ip %q -> %q, want %q", tc.in, out["ip"], tc.want)
		}
	}
	// ip を持たないイベントには ip を足さない。
	out, _, ok := normalizeAgentEvent(rec, "nginx", map[string]interface{}{"ts": "2026-04-23T10:00:00+09:00", "path": "/"})
	if !ok {
		t.Fatal("event without ip rejected")
	}
	if _, has := out["ip"]; has {
		t.Fatal("ip key added to an event that had none")
	}
}
