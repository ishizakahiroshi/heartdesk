package monitor

import (
	"encoding/json"

	"github.com/ishizakahiroshi/heartdesk/internal/attention"
)

// collectorObject は、raw が収集に成功した報告で、required の欄がそろっているかを返す（attention.CollectorObject）。
func collectorObject(raw json.RawMessage, required ...string) bool {
	return attention.CollectorObject(raw, required...)
}
