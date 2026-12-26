package attention

import (
	"fmt"
	"strings"
	"time"
)

// 守りの更新・再起動待ち・証明書・控えの文。

const (
	noteNoUpdates     = "残っていません"
	noteListUnread    = "更新の一覧を読めません"
	noteNoKernel      = "カーネルの版を読めません"
	noteNoExpiry      = "証明書の期限を読めません"
	noteNoBackupPlace = "置き場を読めないか、見に行く設定がありません"
	noteBackupDate    = "日付のおかしいバックアップがあり、新しい物があるか分かりません"
	noteEmptyBackup   = "中身の無いファイルがあります"
)

// checkedText は、確かめた時刻の文。更新を入れた直後は、次の報告まで「残っています」のままなので、いつも添える。
func checkedText(now, at time.Time, fresh bool) string {
	if fresh {
		return "確かめたのは " + clock(now, at) + " です。"
	}
	return lastSeenText(now, at, false)
}

// ---- 守りの更新 ----

// pendingUpdates は、1 台に残っている守りの更新。
type pendingUpdates struct {
	count          int  // 0 なら、数は分からない
	partial        bool // 一覧が古い。ほかにもあるかもしれない
	auto           bool // 自動で更新が入る台か
	since          time.Time
	atLeast, fresh bool
	measuredAt     time.Time
}

// amount は「3 件」「少なくとも 3 件」。数が分からなければ空。
func (p pendingUpdates) amount() string {
	switch {
	case p.count <= 0:
		return ""
	case p.partial:
		return fmt.Sprintf("少なくとも %d 件", p.count)
	}
	return fmt.Sprintf("%d 件", p.count)
}

func noteOldList(now, at time.Time) string {
	if at.IsZero() {
		return "更新の一覧を取り直した時刻が分かりません"
	}
	if at.After(now) {
		return "更新の一覧を取り直した時刻が、いまより先になっています（" + clock(now, at) + "）"
	}
	return "更新の一覧が古いままです（取り直しは " + clock(now, at) + "）"
}

func noteAutoUpdates(p pendingUpdates) string { return p.amount() + "（自動で入る予定）" }

func noteUpdates(now time.Time, p pendingUpdates) string {
	text := p.amount()
	if text == "" {
		text = "残っています"
	}
	return text + valueTime(now, p.measuredAt, p.fresh)
}

func titleUpdates(machine string) string {
	return machine + "に、セキュリティ更新が残っています"
}

func detailUpdates(now time.Time, p pendingUpdates) string {
	text := sinceText(now, p.since, p.atLeast) + p.amount() + "残っています。"
	if p.auto {
		text += "自動で更新が入る設定ですが、まだ入っていません。"
	}
	return text + checkedText(now, p.measuredAt, p.fresh)
}

func partUpdates(machine string, p pendingUpdates) string {
	return strings.TrimSpace(machine + " " + p.amount())
}

func gatherUpdates(now time.Time, parts []gatheredPart) (title, detail string) {
	return fmt.Sprintf("%d 台に、セキュリティ更新が残っています", len(parts)), gatheredDetail(now, parts)
}

func gatherReboot(now time.Time, parts []gatheredPart) (title, detail string) {
	return fmt.Sprintf("%d 台が、再起動を待っています", len(parts)), "新しいカーネルは、再起動するまで使われません。" + gatheredDetail(now, parts)
}

// gatheredShown は、まとめた件の説明に並べる台の数の上限。残りは数で書く（machines には全部入る）。
const gatheredShown = 10

// gatheredDetail は「web 3 件・db 少なくとも 2 件。いちばん前に確かめた台は 9:05 です。」の形。
func gatheredDetail(now time.Time, parts []gatheredPart) string {
	var names []string
	var at time.Time
	for i, p := range parts {
		if i < gatheredShown {
			names = append(names, p.answer.Part)
		}
		at = oldest(at, p.answer.MeasuredAt)
	}
	text := strings.Join(names, "・")
	if more := len(parts) - len(names); more > 0 {
		text += fmt.Sprintf(" ほか %d 台", more)
	}
	text += "。"
	if at.IsZero() {
		return text
	}
	return text + "確かめたのは、いちばん古い台で " + clock(now, at) + " です。"
}

// ---- 再起動待ち ----

func noteKernel(k kernelReading) string {
	if !k.Pending {
		return "最新のカーネルで動いています"
	}
	return "入っている最新は " + shown(k.Latest)
}

func titleReboot(machine string) string { return machine + "が、再起動を待っています" }

func detailReboot(now time.Time, k kernelReading, since time.Time, atLeast bool, at time.Time, fresh bool) string {
	running := "動いているカーネルは分かりません。"
	if k.Current != "" {
		running = "動いているカーネルは " + shown(k.Current) + " です。"
	}
	return sinceText(now, since, atLeast) + "新しいカーネル（" + shown(k.Latest) + "）が、再起動を待っています。" + running + checkedText(now, at, fresh)
}

// ---- 証明書 ----

// leftText は「6 日」。1 日に満たなければ「1 日以内」。
func leftText(left time.Duration) string {
	if left < 24*time.Hour {
		return "1 日以内"
	}
	return fmt.Sprintf("%d 日", int(left/(24*time.Hour)))
}

func noteCert(c certReading, left time.Duration) string {
	text := "残り " + leftText(left)
	if c.expired(left) {
		text = "期限切れ"
	}
	if c.RenewFailed {
		text += "（自動更新が失敗しています）"
	}
	return text
}

func titleCert(machine string, c certReading, left time.Duration) string {
	switch {
	case c.expired(left):
		return machine + "の証明書が切れています"
	case left < 24*time.Hour:
		return machine + "の証明書が、1 日以内に切れます"
	}
	return machine + "の証明書が、あと " + leftText(left) + "で切れます"
}

func detailCert(now time.Time, c certReading, left time.Duration, at time.Time, fresh bool) string {
	expiry := clock(now, c.Expiry)
	if c.DateOnly {
		expiry = strings.TrimSuffix(expiry, " 0:00")
		if expiry == "0:00" {
			expiry = "今日"
		}
	}
	text := "期限は " + expiry + " です。"
	if c.RenewFailed {
		text += "自動更新が失敗しています。"
	}
	return text + lastSeenText(now, at, fresh)
}

// ---- 控え ----

func noteBackup(now time.Time, b backupReading) string {
	text := "最後は " + clock(now, b.Newest)
	if b.Newest.IsZero() {
		text = "1 つもありません"
	}
	if b.Empty {
		text += "（" + noteEmptyBackup + "）"
	}
	if !b.Other.IsZero() {
		text += "（もう 1 つの置き場の最後は " + clock(now, b.Other) + "）"
	}
	return text
}

func titleBackup(machine string, b backupReading) string {
	if b.Newest.IsZero() {
		return machine + "に、バックアップが 1 つもありません"
	}
	return machine + "の、新しいバックアップがありません"
}

func detailBackup(now time.Time, b backupReading, at time.Time, fresh bool) string {
	text := "置き場は読めますが、バックアップのファイルがありません。"
	if !b.Newest.IsZero() {
		text = "いちばん新しい物は " + clock(now, b.Newest) + " です。"
	}
	if b.Empty {
		if b.Newest.IsZero() {
			text = "使えるバックアップがありません。"
		}
		text += noteEmptyBackup + "。"
	}
	return text + checkedText(now, at, fresh)
}
