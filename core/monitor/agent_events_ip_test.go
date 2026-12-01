package monitor

import (
	"encoding/json"
	"testing"
)

// 読み手は json:"ip" のタグでイベントを読み、encoding/json はキーの大文字小文字を区別しない。
// 綴りの違う ip のキーも保存前に 1 つの "ip" にまとめて絞り、読み手に元の値を届けない。
func TestNormalizeAgentEventSanitizesIPKeyVariants(t *testing.T) {
	rec := agentReportRecord{AgentID: "alpha-vps-main", AgentType: "vps"}
	bad := "203.0.113.14');x();//"
	cases := []struct {
		name string
		ev   map[string]interface{}
		want string
	}{
		{"upper", map[string]interface{}{"IP": bad}, ""},
		{"mixed", map[string]interface{}{"Ip": bad}, ""},
		{"mixed2", map[string]interface{}{"iP": bad}, ""},
		{"upper-valid", map[string]interface{}{"IP": "203.0.113.20"}, "203.0.113.20"},
		{"exact-wins", map[string]interface{}{"ip": "203.0.113.21", "IP": bad}, "203.0.113.21"},
		{"exact-bad", map[string]interface{}{"ip": bad, "IP": "203.0.113.22"}, ""},
	}
	for _, tc := range cases {
		tc.ev["ts"] = "2026-04-23T10:00:00+09:00"
		tc.ev["path"] = "/"
		out, _, ok := normalizeAgentEvent(rec, "honeypot", tc.ev)
		if !ok {
			t.Fatalf("%s: normalizeAgentEvent ok=false", tc.name)
		}
		for k := range out {
			if k != "ip" && (k == "IP" || k == "Ip" || k == "iP") {
				t.Fatalf("%s: key %q kept as-is", tc.name, k)
			}
		}
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var hp hpRecord
		if err := json.Unmarshal(raw, &hp); err != nil {
			t.Fatal(err)
		}
		if hp.IP != tc.want {
			t.Fatalf("%s: decoded ip = %q, want %q", tc.name, hp.IP, tc.want)
		}
	}
}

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
