package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

// 更新（updates）から出す通知の rule ID。
const (
	ruleSecurityUpdatesPending  = "security_updates_pending"
	ruleRebootRequired          = "reboot_required"
	ruleUpdatesCollectionFailed = "updates_collection_failed"
)

// UpdatesAlertRuleIDs は UpdatesAlertEvents が出す rule ID（登録と画面の一覧に使う）。
var UpdatesAlertRuleIDs = []string{ruleSecurityUpdatesPending, ruleRebootRequired, ruleUpdatesCollectionFailed}

// securityListShown は通知の本文に名前を並べるセキュリティ更新の上限。
const securityListShown = 10

// updatesEventsNow は「1 日 1 回」の日付を決める時計（テストで差し替える）。
var updatesEventsNow = time.Now

// UpdatesAlertEvents は各 VPS の最新の updates から、通知を出す観測を作る。
//
//   - security_updates_pending: セキュリティ更新が入っていない。残っている更新の組
//     （名前と版）が変わったときに 1 回だけ知らせる（新しい修正が出た・一部だけ入れた）。
//     全部入れると何も出さない
//   - reboot_required: 動いているカーネルが、入っている最新と違う。入っている最新の
//     カーネルごとに 1 回だけ知らせる
//   - updates_collection_failed: Agent が更新の一覧を読めなかった。同じ理由なら 1 日 1 回
//
// 判定済みの事実だけを返す（同じ ID の再送は alerts 側が防ぐ）。
func UpdatesAlertEvents(cfg *config.AppConfig) ([]alerts.Event, error) {
	return updatesAlertEvents(cfg, latestUpdatesFromHistory)
}

func updatesAlertEvents(cfg *config.AppConfig, get func(string) (UpdatesData, bool, error)) ([]alerts.Event, error) {
	if cfg == nil {
		return nil, nil
	}
	ids := make([]string, 0, len(cfg.Agents))
	for id := range cfg.Agents {
		// 種類では絞らない。apt の無い台（FreeBSD のレンタル等）は updates を送らないので、
		// 下の「見つからない」で飛ばされる。
		if isValidAgentID(id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	events := []alerts.Event{}
	failed := false
	today := updatesEventsNow().Format("2006-01-02")
	for _, id := range ids {
		d, found, err := get(id)
		if err != nil {
			failed = true
			continue
		}
		if !found {
			continue // 報告が届いていない台は、ほかの監視（死活）が受け持つ
		}
		add := func(rule, identity, message string) {
			sum := sha256.Sum256([]byte(id + "\x00" + rule + "\x00" + identity))
			events = append(events, alerts.Event{ID: hex.EncodeToString(sum[:]), RuleID: rule, Message: message})
		}
		if d.UpdateListStatus == "error" {
			reason := d.UpdateListError
			if reason == "" {
				reason = "unknown"
			}
			add(ruleUpdatesCollectionFailed, reason+"\x00"+today,
				fmt.Sprintf("更新の一覧が取れません: %s（理由: %s）。セキュリティ更新が残っているかは分かりません", id, reason))
		} else if d.SecurityCount > 0 {
			keys := securityUpdateKeys(d.SecurityList)
			add(ruleSecurityUpdatesPending, strings.Join(keys, "\n"),
				fmt.Sprintf("セキュリティ更新が入っていません: %s（%d 件: %s）", id, d.SecurityCount, shortNameList(keys)))
		}
		if d.KernelOutdated && d.KernelLatest != "" {
			add(ruleRebootRequired, d.KernelLatest,
				fmt.Sprintf("再起動待ち: %s（動いているカーネル %s、入っている最新 %s）", id, d.KernelCurrent, d.KernelLatest))
		}
	}
	if failed {
		return events, fmt.Errorf("updates history unavailable")
	}
	return events, nil
}

// securityUpdateKeys は apt list の行を「名前 版」にして並べ替える（通知の ID と本文に使う）。
func securityUpdateKeys(lines []string) []string {
	keys := make([]string, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		if slash := strings.Index(name, "/"); slash >= 0 {
			name = name[:slash]
		}
		key := name
		if len(fields) > 1 {
			key += " " + fields[1]
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// shortNameList は名前だけを最大 securityListShown 件並べ、残りは件数で書く。
func shortNameList(keys []string) string {
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		names = append(names, strings.SplitN(key, " ", 2)[0])
	}
	if len(names) <= securityListShown {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:securityListShown], ", ") + fmt.Sprintf(" ほか %d 件", len(names)-securityListShown)
}
