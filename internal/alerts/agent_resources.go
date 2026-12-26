package alerts

import (
	"log"
	"slices"
	"strings"
	"sync"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// RuleAgentResourceHigh は「サーバーのメモリ・ディスクなどがしきい値を超えたまま続いている」を知らせるルールの ID。
//
// memory_high などの ID のままでは使わない。あちらは、この中央の機械 1 台の知らせで、もう 1 台の中央があっても
// 控えない（peer.go の localRules）。こちらは両方の中央から見えるので、控える。
const RuleAgentResourceHigh = "agent_resource_high"

var loggedAgentResources sync.Map

// AgentResourceMetrics は [alerts] agent_resources に書いてある指標を、ResourceMetricDefs の順に返す。
// 知らない名前と、サーバーの報告に無い指標は、ログに 1 回出して無視する。何も無ければ、このルールは起きない。
func AgentResourceMetrics(cfg *config.AppConfig) []ResourceMetricDef {
	if cfg == nil {
		return nil
	}
	var wanted []string
	for _, id := range cfg.Alerts.AgentResources {
		id = strings.TrimSpace(id)
		if def, ok := ResourceMetricDefByID(id); ok && !def.LocalOnly {
			wanted = append(wanted, id)
		} else if _, logged := loggedAgentResources.LoadOrStore(id, true); !logged {
			log.Printf("WARN: config: [alerts] agent_resources: %q cannot be used here; ignoring it", id)
		}
	}
	return slices.DeleteFunc(slices.Clone(ResourceMetricDefs), func(def ResourceMetricDef) bool { return !slices.Contains(wanted, def.ID) })
}
