package monitor

import (
	"reflect"
	"testing"
)

func TestNCWhitelistKey(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":        "203.0.113.7/32",
		" 203.0.113.7 ":      "203.0.113.7/32",
		"203.0.113.7/32":     "203.0.113.7/32",
		"2001:db8::1":        "2001:db8::1/128",
		"2001:0db8:0:0::1":   "2001:db8::1/128",
		"2001:db8::1/128":    "2001:db8::1/128",
		"192.0.2.0/24":       "192.0.2.0/24",
		"2001:db8::/48":      "2001:db8::/48",
		"::ffff:203.0.113.7": "203.0.113.7/32",
		"not-an-ip":          "not-an-ip",
		"":                   "",
	}
	for in, want := range cases {
		if got := ncWhitelistKey(in); got != want {
			t.Errorf("ncWhitelistKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// IPv6 は /128、CIDR はそのままで登録し、Nextcloud に既にある正しい登録を消さない。
func TestPlanNCWhitelistSyncKeepsIPv6AndCIDR(t *testing.T) {
	registered := map[int]string{
		1: "203.0.113.7/32",
		2: "2001:db8::1/128",
		3: "192.0.2.0/24",
		4: "198.51.100.9/32", // 台帳に無い → 消す
	}
	data := []SSHAllowedIP{
		{IP: "203.0.113.7", Name: "host-1"},
		{IP: "2001:db8::1", Name: "host-2"},
		{IP: "192.0.2.0/24", Name: "lan"},
		{IP: "2001:db8::2", Name: "host-3"},
	}
	adds, deletes := planNCWhitelistSync(registered, data)
	wantAdds := []ncWhitelistAdd{{slot: 5, cidr: "2001:db8::2/128", name: "host-3"}}
	if !reflect.DeepEqual(adds, wantAdds) {
		t.Fatalf("adds = %+v, want %+v", adds, wantAdds)
	}
	if !reflect.DeepEqual(deletes, []int{4}) {
		t.Fatalf("deletes = %v, want [4]", deletes)
	}
}
