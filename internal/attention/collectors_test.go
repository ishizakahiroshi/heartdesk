package attention

import (
	"encoding/json"
	"testing"
)

// ディスクの欄が無いことと、値が 0 であることを見分ける。見分けないと、欄の欠けた報告が「0%」や「空き 0」になる。
func TestReadDisksKeepsMissingFieldsApartFromZero(t *testing.T) {
	disks, ok := ReadDisks(json.RawMessage(`{"disk":[{"mount_point":"/","total_kb":10},{"mount_point":"/data","usage_percent":0,"used_kb":0,"available_kb":0}]}`))
	if !ok || len(disks) != 2 {
		t.Fatalf("disks = %+v %v", disks, ok)
	}
	if d := disks[0]; d.MountPoint != "/" || d.UsagePercent != nil || d.UsedKB != nil || d.AvailableKB != nil {
		t.Errorf("missing fields = %+v", d)
	}
	if d := disks[1]; d.UsagePercent == nil || d.UsedKB == nil || d.AvailableKB == nil || *d.UsagePercent != 0 || *d.UsedKB != 0 || *d.AvailableKB != 0 {
		t.Errorf("zeros = %+v", d)
	}
	for _, raw := range []string{"", "null", "{}", "[]", `{"disk":null}`, `{"_error":"timeout","disk":[]}`, `{"cpu":{}}`, `{"disk":[{"usage_percent":"9"}]}`, "{"} {
		if disks, ok := ReadDisks(json.RawMessage(raw)); ok || disks != nil {
			t.Errorf("%s: %+v", raw, disks)
		}
	}
}
