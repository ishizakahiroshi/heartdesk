package monitor

import "testing"

func TestOpenSSLConnectAddressSupportsIPv6(t *testing.T) {
	got := sslConnectAddress("::1", "443")
	if got != "[::1]:443" {
		t.Fatalf("address = %q, want [::1]:443", got)
	}
}

// 証明書の自動更新の状態は、ログの最後に現れた結果で決める。
// タイマーが動いていても、更新に失敗し続けていることを「正常」と出さない。
func TestApplyRenewalLogUsesTheLastResult(t *testing.T) {
	const (
		notDue  = "Certificate not yet due for renewal\n"
		failed  = "Failed to renew certificate example.com with error: synthetic\n"
		renewed = "Congratulations, all renewals succeeded\n"
	)
	for _, tc := range []struct{ name, log, status, class string }{
		{"no log", "", "タイマー稼働中", "ok"},
		{"failure after a normal run", notDue + failed, "失敗", "danger"},
		{"failure line that contains a success word", "All renewals failed. The following certificates could not be renewed:\n", "失敗", "danger"},
		{"recovered", failed + renewed, "更新成功", "ok"},
		{"not due", failed + notDue, "正常（更新不要）", "ok"},
	} {
		d := SSLData{LeStatus: "タイマー稼働中", LeStatusClass: "ok"}
		applyRenewalLog(&d, tc.log)
		if d.LeStatus != tc.status || d.LeStatusClass != tc.class {
			t.Errorf("%s: got %s/%s, want %s/%s", tc.name, d.LeStatus, d.LeStatusClass, tc.status, tc.class)
		}
	}
}
