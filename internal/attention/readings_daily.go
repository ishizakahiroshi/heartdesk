package attention

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// 守りの更新・再起動待ち・証明書・控えの値の読み方。端末は、これらを 1 時間ごと（変わったときだけ送る設定では 1 日 1 回）に送る。
// 判定（check_updates.go・check_dated.go）と記録（history.go）が、同じ読み方をする。
//
// 日時は、端末が時差を付けずに書く。同じ報告の reported_at に付いている時差で読む。端末の作りによっては、reported_at だけを
// 協定世界時（Z）で書くので、台の時差が分からない（readPast）。

const (
	collectorSSL    = "ssl"
	collectorBackup = "backup"
)

// zone は、この報告の日時を読む時差。
func (s Sample) zone() *time.Location { return s.measuredThere().Location() }

// measuredThere は、端末の時計で、測った時刻。写しの日付など、端末が書いた日時と比べるのに使う。
func (s Sample) measuredThere() time.Time {
	if s.ReportedAt.IsZero() {
		return s.MeasuredAt
	}
	return s.ReportedAt
}

// readLocal は「2026-12-28 10:00:00」を読む。読めなければゼロ値。
func (s Sample) readLocal(text string) time.Time {
	at, err := time.ParseInLocation(time.DateTime, text, s.zone())
	if err != nil {
		return time.Time{}
	}
	return storable(at)
}

// readPast は、測った時刻より前のはずの日時（一覧の取り直し・写しの日付）を読む。
//
// reported_at が協定世界時で、日時がそれより先なら、台の時差で書いた物を読み違えている。時差で説明できる幅なら、測った時刻と
// する。先の時刻のまま捨てると、東の土地の台が、毎日、時差の長さだけ「分からない」になる。
func (s Sample) readPast(text string) time.Time {
	at, seen := s.readLocal(text), s.measuredThere()
	if _, offset := seen.Zone(); offset == 0 && at.After(seen) && at.Sub(seen) <= widestZone {
		return storable(seen)
	}
	return at
}

// updatesReading は、更新の一覧から読んだ物。
type updatesReading struct {
	ok      bool      // 一覧を読めたか
	refused bool      // 端末が「一覧を読めなかった」と言ったか
	pending int       // 残っている守りの更新
	marked  int       // そのうち、配布元がセキュリティの修正と印を付けた物（知らせが数える物）
	total   int       // 守りかどうかによらない、更新の数
	auto    bool      // 自動で更新が入る台か
	asked   bool      // auto を、端末が確かめられたか（自動更新の係のようすを、時間内に聞けないことがある）
	listAt  time.Time // 端末が一覧を最後に取り直した時刻
}

func readUpdates(s Sample, patterns []string) updatesReading {
	r := updatesReading{}
	if !CollectorObject(s.Raw) {
		return r
	}
	var report struct {
		Count    int      `json:"update_count"`
		List     []string `json:"update_list"`
		Status   string   `json:"update_list_status"`
		Auto     *bool    `json:"auto_enabled"`
		Service  *string  `json:"update_svc"`
		ListLast string   `json:"update_list_last"`
	}
	_ = json.Unmarshal(s.Raw, &report) // 型の違う欄は、無かったことになる（一覧を読めたかは PendingSecurity が決める）
	r.pending, r.ok = PendingSecurity(s.Raw, patterns)
	r.refused = report.Status == "error"
	if r.ok {
		r.marked, r.total = len(SecurityUpdates(report.List)), max(report.Count, len(report.List))
		if r.pending == 0 && r.total > len(report.List) {
			r.ok = false // 一覧が途中で切れている。残りが無いとは言えない
		}
	}
	r.auto, r.listAt = report.Auto != nil && *report.Auto, s.readPast(report.ListLast)
	r.asked = report.Auto != nil && (r.auto || report.Service == nil || *report.Service != "")
	return r
}

// held は、残っている更新を、自動で入るのを待たずに件にするか（記録の Held）。端末が確かめられなかったときは、前に確かめられた
// 答え before を使う。1 度も無ければ、自動でない台とする。
func (r updatesReading) held(before *bool) bool {
	if !r.asked && before != nil {
		return !*before
	}
	return !r.auto
}

// kernelReading は、動いているカーネルと、入っている最新。
type kernelReading struct {
	Current string `json:"current,omitempty"`
	Latest  string `json:"latest,omitempty"`
	Pending bool   `json:"pending,omitempty"` // 再起動待ちか
}

// readKernel は updates の値からカーネルの版を読む。更新の一覧を読めなかった報告でも読める。版が空なら ok=false。
// 端末が「違う」と言っていれば、知らせ（reboot_required）と同じく、動いている版が空でも再起動待ちとする。
func readKernel(s Sample) (kernelReading, bool) {
	var report struct {
		Current  string `json:"kernel_current"`
		Latest   string `json:"kernel_latest"`
		Outdated bool   `json:"kernel_outdated"`
	}
	if !CollectorObject(s.Raw) || json.Unmarshal(s.Raw, &report) != nil || report.Latest == "" || report.Current == "" && !report.Outdated {
		return kernelReading{}, false
	}
	return kernelReading{shortSubject(report.Current), shortSubject(report.Latest), report.Outdated || report.Current != report.Latest}, true
}

// certReading は、証明書の期限と、自動更新のようす。残り日数は、端末が数えた物を使わず、見るたびに期限から数える。
type certReading struct {
	Expiry      time.Time `json:"expiry"`
	DateOnly    bool      `json:"date_only,omitempty"` // 時刻が無く、Expiry はその日の 0 時か
	RenewFailed bool      `json:"renew_failed,omitempty"`
	RenewUnsure bool      `json:"renew_unsure,omitempty"` // 自動更新がうまくいっているかを、この値は言っていないか
}

// renewedStatuses は、自動更新が失敗していない証拠になる言葉。「タイマー稼働中」や「不明」は、端末が更新の記録から結果を
// 読めなかったときの言葉で、失敗が直った証拠にならない。
var renewedStatuses = []string{"更新成功", "正常（更新不要）"}

// after は、前に使えた値 before のあとに届いた値 c の読み方。前に失敗していて、直ったとも言わず、期限も延びていなければ、
// 失敗したまま。
func (c certReading) after(before certReading) certReading {
	c.RenewFailed = c.RenewFailed || before.RenewFailed && c.RenewUnsure && !c.Expiry.After(before.Expiry)
	return c
}

// certExpiry は「2026-12-28(月) 10:00:00」と「2026-12-28」。
var certExpiry = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})(?:\([^()]{1,12}\))?(?: (\d{2}:\d{2}:\d{2}))?$`)

func readCert(s Sample) (certReading, bool) {
	var report struct {
		Expiry string `json:"ssl_expiry"`
		Status string `json:"le_status"`
		Class  string `json:"le_status_class"`
	}
	if !CollectorObject(s.Raw) || json.Unmarshal(s.Raw, &report) != nil {
		return certReading{}, false
	}
	parts := certExpiry.FindStringSubmatch(report.Expiry)
	if parts == nil {
		return certReading{}, false
	}
	c := certReading{DateOnly: parts[2] == "", RenewFailed: report.Class == "danger" || report.Status == "失敗"}
	c.RenewUnsure = !c.RenewFailed && !slices.Contains(renewedStatuses, report.Status)
	if c.DateOnly {
		parts[2] = "00:00:00"
	}
	c.Expiry = s.readLocal(parts[1] + " " + parts[2])
	return c, !c.Expiry.IsZero()
}

// backupReading は、控えの写しの新しさ。古いかは、写しを見た時刻と比べて、読んだときに決める。いまの時刻と比べると、
// 収集が止まっただけの台が「控えが古い」になる。
type backupReading struct {
	Newest time.Time `json:"newest,omitzero"` // 見えている写しのうち、いちばん新しい物。1 つも無ければゼロ値
	Old    bool      `json:"old,omitempty"`   // 新しい写しが無い（1 つも無いときも）
	Other  time.Time `json:"other,omitzero"`  // 新しい写しはあるが、もう 1 つの置き場の最後が古いときの、その時刻
	Empty  bool      `json:"empty,omitempty"` // Newest のあとに、中身の無いファイルがあるか（写しを作り損ねている）

	strange bool // 日付のおかしい写しがあって、分からないか（値が使えないときだけ）
}

// backupPlaces は、控えの置き場ごとの欄。端末は、読めた置き場に写しが無ければ空の一覧、置き場が無い・読めない・見に行く
// 設定が無いときは null を送る（この 3 つは区別が付かない）。
var backupPlaces = []string{"backup_files", "nc_backup_files"}

// readBackup は控えの値を読む。
//
// 中身の無いファイル（emptyBackup より小さい）は、写しに数えない（ディスクがいっぱいの日や、データベースに入れなかった日に、
// 名前だけができる）。新しい写しが無く、日付のおかしい写しが
// あれば、それが新しい写しかもしれないので分からない（ok=false）。写しも中身の無いファイルも見えず、null の置き場があるときも同じ。
func readBackup(s Sample) (backupReading, bool) {
	var fields map[string]json.RawMessage
	if !CollectorObject(s.Raw) || json.Unmarshal(s.Raw, &fields) != nil {
		return backupReading{}, false
	}
	seenAt := s.measuredThere()
	hidden, strange := false, false // null の置き場と、日付のおかしい写しがあるか
	var empty []time.Time           // 中身の無いファイルの日付
	var newest []time.Time          // 写しの見えた置き場ごとの、いちばん新しい物
	for _, name := range backupPlaces {
		var files []struct {
			Date string          `json:"date"`
			Size json.RawMessage `json:"size"` // 端末は、バイト数を文字列で書く。無い・数でない物は、大きさが分からないだけ
		}
		if json.Unmarshal(fields[name], &files) != nil || files == nil {
			hidden = true
			continue
		}
		var last time.Time
		for _, file := range files {
			at := s.readPast(file.Date)
			if size, err := strconv.ParseFloat(strings.Trim(string(file.Size), `"`), 64); err == nil && size < emptyBackup {
				empty = append(empty, at)
			} else if at.IsZero() || at.After(seenAt.Add(futureMargin)) {
				strange = true
			} else if at.After(last) {
				last = at
			}
		}
		if !last.IsZero() {
			newest = append(newest, last)
		}
	}
	if len(newest) == 0 {
		return backupReading{Old: true, Empty: len(empty) > 0, strange: strange}, !strange && (!hidden || len(empty) > 0)
	}
	old := func(at time.Time) bool { return seenAt.Sub(at) >= oldBackup }
	b := backupReading{Newest: slices.MaxFunc(newest, time.Time.Compare)}
	b.Empty = slices.ContainsFunc(empty, b.Newest.Before)
	if b.Old = old(b.Newest); b.Old && strange {
		return backupReading{strange: true}, false
	} else if !b.Old {
		if other := oldest(newest...); old(other) {
			b.Other = other
		}
	}
	return b, true
}

// dailyReading は、項目の答えに使える値かと、覚えておく中身。
type dailyReading struct {
	usable bool
	value  json.RawMessage // reboot・cert・backup だけ。updates は、残っている状態の記録（Track）に持つ
}

// follow は、覚えておく中身を、前に覚えた物 before に続けて読んだ物にする。
func follow(check string, before, value json.RawMessage) json.RawMessage {
	var was, is certReading
	if check != CheckCert || len(before) == 0 || json.Unmarshal(before, &was) != nil || json.Unmarshal(value, &is) != nil {
		return value
	}
	return kept(is.after(was), true).value
}

// daily は、もとの収集を 1 日 1 回まで待つ項目か。
func daily(check string) bool {
	switch check {
	case CheckUpdates, CheckReboot, CheckCert, CheckBackup:
		return true
	}
	return false
}

// readDaily は、項目の答えに使える値かを決める。
func readDaily(check string, s Sample, patterns []string) dailyReading {
	switch check {
	case CheckUpdates:
		r := readUpdates(s, patterns)
		// 0 件は、古い一覧では答えにならない。残りがあることは、古い一覧でも分かる。
		return dailyReading{usable: r.ok && (r.pending > 0 || recent(s.measuredThere(), r.listAt, staleList))}
	case CheckReboot:
		return kept(readKernel(s))
	case CheckCert:
		return kept(readCert(s))
	case CheckBackup:
		return kept(readBackup(s))
	}
	return dailyReading{}
}

func kept(value any, ok bool) dailyReading {
	if !ok {
		return dailyReading{}
	}
	raw, err := json.Marshal(value)
	return dailyReading{usable: err == nil, value: raw}
}

// lastRead は、項目に使えた最後の値と、測った時刻を返す。latest は、それが最後に届いた値か（そのあとに届いた値が
// 使えなければ false）。悪いと分かった値は、直った値が届くまで、ここから出てくる。記録のほうが新しいのは、値を写してから記録を
// 写すまでの間に、報告が届いたとき。記録にあるのが、最後に届いた値。
func lastRead[T any](m *Machine, check, collector string, read func(Sample) (T, bool)) (value T, at time.Time, latest bool) {
	arrived, usable := m.Latest[collector], m.Usable[check]
	newer := len(usable.Raw) > 0 && arrived.MeasuredAt.Before(usable.MeasuredAt)
	if value, latest = read(arrived); latest && !newer {
		return value, arrived.MeasuredAt, true
	}
	var before T
	if len(usable.Raw) == 0 || json.Unmarshal(usable.Raw, &before) != nil {
		return before, time.Time{}, false
	}
	return before, usable.MeasuredAt, newer
}
