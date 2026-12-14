package monitor

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ishizakahiroshi/heartdesk/internal"
)

func nc4xxLogDirPath() string { return heartdesk.Path("data/json/nc4xx") }

// NC4xxRecord は NC 4xx アクセスログの1件
type NC4xxRecord struct {
	Ts     string `json:"ts"`
	IP     string `json:"ip"`
	Status string `json:"status"`
	Path   string `json:"path"`
	Query  string `json:"query"`
	Method string `json:"method"`
}

// nc4xxFileRecord は data/json/nc4xx/nc4xx_YYYYMM.jsonl の 1 行を読むための型。
// 書き手（scheduler の extract）は status を JSON の数値で書く。NC4xxRecord は応答の型
// （status は文字列）なので、読み取りにはこちらを使う。
type nc4xxFileRecord struct {
	Ts     string      `json:"ts"`
	IP     string      `json:"ip"`
	Status nc4xxStatus `json:"status"`
	Path   string      `json:"path"`
	Query  string      `json:"query"`
	Method string      `json:"method"`
	UA     string      `json:"ua"`
}

// nc4xxStatus は status を数値（404）でも文字列（"404"）でも受け、文字列で持つ。
type nc4xxStatus string

func (s *nc4xxStatus) UnmarshalJSON(b []byte) error {
	var v interface{}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch t := v.(type) {
	case float64:
		*s = nc4xxStatus(strconv.Itoa(int(t)))
	case string:
		*s = nc4xxStatus(t)
	case nil:
		*s = ""
	default:
		return fmt.Errorf("nc4xx status: unexpected JSON type %T", v)
	}
	return nil
}

// NC4xxResponse は /api/monitor/nc4xx_access のレスポンス
type NC4xxResponse struct {
	Records  []NC4xxRecord     `json:"records"`
	Total    int               `json:"total"`
	Flags    map[string]string `json:"flags"`
	DaysSpan int               `json:"days_span"`
}

// GetNC4xxAccess は nc4xx JSONL ログからアクセス一覧を返す
func GetNC4xxAccess(days, limit int, agentID ...string) NC4xxResponse {
	if days < 1 {
		days = 1
	}
	if days > 30 {
		days = 30
	}
	if limit < 100 {
		limit = 100
	}
	if limit > 3000 {
		limit = 3000
	}

	since := time.Now().In(heartdesk.JST()).Add(-time.Duration(days) * 24 * time.Hour).Unix()
	id := normalizeAgentID(agentID)
	if id != "" {
		return getAgentNC4xxAccess(id, since, days, limit)
	}
	now := time.Now()

	// 今月 + 先月（書き手と同じくプロセスの時間帯の月。月の 1 日から数える）
	var files []string
	for _, ym := range monthKeysBack(now, 2) {
		f := fmt.Sprintf("%s/nc4xx_%s.jsonl", nc4xxLogDirPath(), ym)
		if _, err := os.Stat(f); err == nil {
			files = append(files, f)
		}
	}

	// ファイルは古い行から並ぶので、途中で打ち切らずに期間内の行を全部見て、
	// 新しい順に limit 件を残す。メモリは 2*limit 件ごとに切り詰めて抑える。
	type nc4xxRow struct {
		unix int64
		rec  NC4xxRecord
	}
	rows := make([]nc4xxRow, 0, limit)
	keepNewest := func() {
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].unix > rows[j].unix })
		if len(rows) > limit {
			rows = rows[:limit]
		}
	}
	for _, file := range files {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 512*1024), 512*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				continue
			}
			var raw map[string]interface{}
			if err := json.Unmarshal([]byte(line), &raw); err != nil {
				continue
			}
			tsStr, _ := raw["ts"].(string)
			if tsStr == "" {
				continue
			}
			ts, err := heartdesk.ParseTimestamp(tsStr)
			if err != nil || ts.Unix() < since {
				continue
			}
			ip, _ := raw["ip"].(string)
			// status は JSON 数値（404 等）なので float64 → string 変換
			var status string
			switch v := raw["status"].(type) {
			case float64:
				status = strconv.Itoa(int(v))
			case string:
				status = v
			}
			path, _ := raw["path"].(string)
			query, _ := raw["query"].(string)
			method, _ := raw["method"].(string)
			// タイムスタンプを JST 表示形式に変換
			tsDisplay := heartdesk.FormatDatetime(ts.In(heartdesk.JST()))
			rows = append(rows, nc4xxRow{unix: ts.Unix(), rec: NC4xxRecord{
				Ts:     tsDisplay,
				IP:     ip,
				Status: status,
				Path:   path,
				Query:  query,
				Method: method,
			}})
			if len(rows) >= 2*limit {
				keepNewest()
			}
		}
		f.Close()
	}

	// 新しい順に limit 件
	keepNewest()
	records := make([]NC4xxRecord, 0, len(rows))
	for _, row := range rows {
		records = append(records, row.rec)
	}

	// days_span: 直近レコードと最古レコードのUNIX差（Tsは表示形式なので期間を days で近似）
	daysSpan := days

	// 国旗取得
	ipSet := make(map[string]bool)
	for _, r := range records {
		if r.IP != "" && r.IP != "127.0.0.1" {
			ipSet[r.IP] = true
		}
	}
	var uniqueIPs []string
	for ip := range ipSet {
		uniqueIPs = append(uniqueIPs, ip)
	}
	flags := GetCountryFlags(uniqueIPs)

	return NC4xxResponse{
		Records:  records,
		Total:    len(records),
		Flags:    flags,
		DaysSpan: daysSpan,
	}
}

func getAgentNC4xxAccess(agentID string, since int64, days, limit int) NC4xxResponse {
	events, _ := TailJSONL[NginxLogEvent](webAccessJSONLPath(agentID), limit*4)
	records := make([]NC4xxRecord, 0, limit)
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if ev.Status < 400 || ev.Status >= 500 {
			continue
		}
		pathOnly := ev.Path
		if idx := len(pathOnly); idx > 0 {
			parts := []rune(pathOnly)
			for j, c := range parts {
				if c == '?' {
					pathOnly = string(parts[:j])
					break
				}
			}
		}
		if pathOnly != nextcloudPath && !strings.HasPrefix(pathOnly, nextcloudPath+"/") {
			continue
		}
		ts, err := time.Parse(time.RFC3339, ev.TS)
		if err != nil || ts.Unix() < since {
			continue
		}
		query := ""
		if q := strings.SplitN(ev.Path, "?", 2); len(q) == 2 {
			query = q[1]
		}
		records = append(records, NC4xxRecord{
			Ts:     heartdesk.FormatDatetime(ts.In(heartdesk.JST())),
			IP:     ev.IP,
			Status: strconv.Itoa(ev.Status),
			Path:   pathOnly,
			Query:  query,
			Method: ev.Method,
		})
		if len(records) >= limit {
			break
		}
	}

	ipSet := make(map[string]bool)
	for _, r := range records {
		if r.IP != "" && r.IP != "127.0.0.1" {
			ipSet[r.IP] = true
		}
	}
	var uniqueIPs []string
	for ip := range ipSet {
		uniqueIPs = append(uniqueIPs, ip)
	}

	return NC4xxResponse{
		Records:  records,
		Total:    len(records),
		Flags:    GetCountryFlags(uniqueIPs),
		DaysSpan: days,
	}
}
