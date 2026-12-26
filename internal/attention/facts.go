package attention

import (
	"encoding/json"
	"time"
)

// 判定に渡す材料の型。
//
// どの型も、最初の値（何も入れない・読めなかった）が「分からない」になるように作る。書き忘れや読み失敗が、
// 正常に化けないようにするため。いま判定している項目は built（judge.go）にある物だけで、まだ使っていない欄には、
// どの項目のための物かを書いてある。

// State は 1 マス・1 件・見張りの状態。最初の値は「分からない」。
type State uint8

const (
	Unknown State = iota // 分からない
	OK                   // 正常
	Off                  // 対象外（理由を必ず添える）
	Act                  // 手を打つ
	Stopped              // 止まっている
)

func (s State) String() string {
	switch s {
	case OK:
		return "ok"
	case Off:
		return "off"
	case Act:
		return "act"
	case Stopped:
		return "stopped"
	}
	return "unknown"
}

// MarshalText は JSON に書く名前を返す。
func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Urgency は、いつまでに手を打つか。数が小さいほど急ぐ。
type Urgency uint8

const (
	NoUrgency Urgency = iota
	Today             // 今日中
	Soon              // 数日のうち
	Later             // それより先
)

func (u Urgency) String() string {
	switch u {
	case Today:
		return "today"
	case Soon:
		return "soon"
	case Later:
		return "later"
	}
	return ""
}

// MarshalText は JSON に書く名前を返す。
func (u Urgency) MarshalText() ([]byte, error) { return []byte(u.String()), nil }

// KindRental は、レンタルサーバーの種類の名前（[agent."<id>"] agent_type と同じ）。
const KindRental = "rental"

// Company は、その台の会社（agent_id の先頭のテナント）。
type Company struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Input は、判定に渡す材料の全部。会社で絞る前の台を入れる。
type Input struct {
	Now      time.Time // 判定する時刻。画面に出す時刻も、この時差で書く
	Watcher  Watcher
	Machines []Machine
	// Additions は、組み込むアプリが足した項目。
	Additions []Addition
}

// Watcher は、見張りの本体（この Monitor）の材料。
type Watcher struct {
	StartedAt time.Time // この回に起動した時刻。分からなければゼロ値（起動の直後とみなさない）
	// AliveUntil は、前の回に、動いていたことが分かっている最後の時刻。分からなければゼロ値で、
	// 起動の直前まで動いていたとみなす（止まっていた時間を長く見積もって、前から黙っている台の赤を消さない）。
	AliveUntil time.Time

	Jobs   Jobs   // jobs（定時の仕事）
	Notify Notify // 知らせる側の故障
}

// Machine は 1 台分の材料。
type Machine struct {
	ID      string
	Name    string // 画面に出す名前
	Company Company
	Kind    string // "vps" / "rental"。分からなければ空（本体のサーバーと同じに扱う）
	// Primary は、見張りの本体が載っている台か。起動したときの自分の設定だけで決める。
	Primary bool
	// Intermittent は、電源を切るのがふだんの台か。
	Intermittent bool
	// Unlisted は、設定に無い台か（鍵だけが残っている・ほかの会社の設定の写しにだけある）。
	// 報告を受け付けていれば「分からない」に、黙っていれば台に入れず数だけにする。
	Unlisted bool
	// Extra は、見張り自身の設定に書いてなく、集約の鍵やほかの会社の設定だけで見ている台か。
	// 会社で分けない構成で、全員に見せる台（死活のカードと同じ台）から外すのに使う。
	Extra bool
	// NotMeasured は、わざと測っていない項目とその理由。
	NotMeasured map[string]string

	Report ReportFacts // report。ほかの項目も、台が黙っているかをこれで見る

	// Latest は、収集の名前（system・services・updates・ssl・backup・agent_schedule など）ごとの、最後に届いた値。
	// 失敗の報告（_error）もそのまま入れる。services・memory・disk・load・updates・reboot・cert・backup の材料。
	Latest map[string]Sample
	// Usable は、項目の名前（CheckMemory・CheckUpdates など。収集の名前ではない）ごとの、その項目の答えに使えた
	// 最後の値。Latest が使えないときに、「情報が届いていません」の数え始めと、最後に見た日に使う。1 つの収集を複数の
	// 項目が使うので、項目ごとに持つ。更新の一覧を読めなかった回の updates は、再起動待ちには使えて、セキュリティ更新には
	// 使えない。reboot・cert・backup は読んだあとの中身（readings_daily.go）も入れる。ほかは時刻だけ（悪いと分かった値は Tracks に残る）。
	Usable map[string]Sample
	// MissingSince は、項目ごとの、使える値が届いていないと最初に気づいた時刻（いま届いていれば無い）。1 度も使える値が
	// 無い項目の、「情報が届いていません」の数え始め（report のほか全部）。
	MissingSince map[string]time.Time
	// Unheard は、項目ごとの、最後に使えた値を測ってから（1 度も無ければ MissingSince から）、台か見張りが止まっていて、報告を
	// 聞いていなかった長さ。値が来ないのを、台が黙っていたせいと分けるのに使う。
	Unheard map[string]time.Duration
	// AutoUpdates は、守りの更新が自動で入る台かの、最後に確かめられた答え（History の Auto）。ListRefused は、端末が更新の一覧を
	// 読めなかったと言ってから、読めた一覧がまだ届いていないか。
	AutoUpdates *bool
	ListRefused bool
	// Tracks は、悪い状態がいつから・何回続いているか。services・memory・disk・load の待ち時間と、updates の 48 時間、reboot の始まり。
	// 直った値が届くまで残るので、収集が失敗し始めても、悪いと分かった件を消さないのにも使う。
	Tracks map[TrackKey]Track
	// TrackFailed は、最後の報告を記録に入れる途中で失敗したか。いつからかを数えられていないので、正常とは言わない。
	TrackFailed bool
	// Levels は、指標の名前（MetricMemory など）ごとの、決めたあとの線。memory・disk・load。見張りの本体の台には、
	// サービスが止まったときの知らせ（決まりの ID ごと。入か切だけ）も入れる。
	Levels map[string]Level
	// SecurityPackages は、配布元の印が無くてもセキュリティ更新に数えるパッケージの名前の形。updates。
	SecurityPackages []string
	// Uses は、ディスクの場所（短くした名前）ごとの、測った日ごとの量（古い順）。disk_full の答えと、disk の急ぎ。
	Uses map[string][]DayUse
}

// Seen は、その台の報告を見たか。
type Seen uint8

const (
	SeenUnread Seen = iota // 調べていない
	SeenNever              // 1 度も届いていない
	SeenYes                // 届いたことがある
)

// Refusal は、受け口が報告を断った理由。決まった名前だけを使い、エラーの文は入れない。
type Refusal string

const (
	RefusedKey     Refusal = "key"     // 署名が合わない・鍵が無い
	RefusedAddress Refusal = "address" // 許可していない接続元
	RefusedLicense Refusal = "license" // ライセンスが合わない
	RefusedBody    Refusal = "body"    // 中身を読めない
	RefusedOld     Refusal = "old"     // 鍵は合うが、前に受け付けた報告より後の物だと言えない
)

// ReportFacts は、報告が届いているかの材料。
type ReportFacts struct {
	Seen   Seen
	LastAt time.Time     // 最後に受け付けた時刻。読めなければゼロ値（黙っている扱い）
	Line   time.Duration // これを超えて来なければ黙っている（[agent_health]）。0 は決められない

	// ConfigUnreadable は、見張りがその会社の設定を読めず、届いた報告を全部断っているか。
	// 見張りが自分で設定を読んで決める。
	ConfigUnreadable bool
	// Revoked は、Vendor Console で失効した台か。届いた報告は、鍵が合っていても全部断っている。
	Revoked bool
	// ClockOffAt は、鍵は合っているのに時計がずれている報告を、最後に断った時刻。
	// 鍵が合ったと確かめた物だけを入れる（赤を「手を打つ」に下げる証拠になるため）。
	ClockOffAt time.Time
	// SaveFailedAt は、受け付けた報告を保存できなかった最後の時刻。
	SaveFailedAt time.Time
	// RefusedAt と RefusedReason は、受け口が最後に断った時刻と理由。鍵が合っているとは限らないので、
	// 添え書きにだけ使い、状態を決めるのに使わない。
	RefusedAt     time.Time
	RefusedReason Refusal
}

// Within は、at の時点で、最後の報告が線の内にあるかを返す。
func (r ReportFacts) Within(at time.Time) bool {
	return r.Seen == SeenYes && !r.LastAt.IsZero() && at.Sub(r.LastAt) <= r.Line
}

// dated は、最後の報告の時刻が分かっていて、画面に「確かめた時刻」として出せるか。見張りの時計が進んでいた間に
// 受けた報告は、時計を直すと先の時刻になる。
func (r ReportFacts) dated(now time.Time) bool {
	return r.Seen == SeenYes && !r.LastAt.IsZero() && !r.LastAt.After(now.Add(futureMargin))
}

// arrivedAt は、この台の報告が最後に届いた時刻。鍵が合っていて、受け付けなかった物（時計のずれ・保存の失敗）も含む。
// 鍵が合っているか分からない RefusedAt は入れない。
func (r ReportFacts) arrivedAt() time.Time {
	newest := r.ClockOffAt
	if r.SaveFailedAt.After(newest) {
		newest = r.SaveFailedAt
	}
	if r.Seen == SeenYes && r.LastAt.After(newest) {
		newest = r.LastAt
	}
	return newest
}

// Sample は、収集 1 つの生の値と、測った時刻。
type Sample struct {
	Raw        json.RawMessage
	MeasuredAt time.Time // 測った時刻（受け取った時刻より先にはならない）
	ReceivedAt time.Time // 受け取った時刻。続いた長さは、知らせと同じく受け取った時刻で数える
	ReportedAt time.Time // 端末が書いた時刻。時差の付いていない日時（更新の一覧・控え・証明書）を読むときの時差に使う
}

// Level は、決めたあとの線 1 つ。Threshold が 0 なら、線が分からない。
type Level struct {
	RuleID    string        `json:"rule_id,omitempty"`   // この線で鳴る知らせの ID
	On        bool          `json:"on,omitempty"`        // その知らせが「入」か（load は「入」の物だけを見る）
	Threshold float64       `json:"threshold,omitempty"` // これ以上で超えている
	Recovery  float64       `json:"recovery,omitempty"`  // 0 でなければ、これを下回るまで件を残す
	Sustain   time.Duration `json:"sustain,omitempty"`   // 超えてから件にするまでの長さ
	// Bridge は、報告ごとの知らせの判定が使う Sustain。測れない間がこれより短ければ、続いていたとみなす（見張りの本体の
	// 台では、Sustain がこれより短いことがある）。
	Bridge time.Duration `json:"bridge,omitempty"`
}

// TrackKey は、続いている悪い状態 1 つの名前。
type TrackKey struct {
	Check   string // 項目の名前
	Subject string // 項目の中の相手（サービスの名前・ディスクの場所・動きの重さの指標の名前）。無ければ空
}

// Track は、悪い状態がいつから・何回続いているか。直った値が届くまで残る。
type Track struct {
	Since      time.Time `json:"since"`              // 始まり（悪い値を最初に受け取った時刻）
	AtLeast    bool      `json:"at_least,omitempty"` // 始まりを見ていないので「少なくとも」と書く
	WaitFrom   time.Time `json:"wait_from,omitzero"` // 台が黙ったあと、続いた長さを数え直した時刻（サービス）。守りの更新では、黙っていた長さだけ Since を後ろへずらした時刻。無ければ Since から
	Count      int       `json:"count,omitempty"`    // 別々に測った報告で、続けて何回見たか（serviceTimes まで）
	MeasuredAt time.Time `json:"measured_at"`        // 最後に見た悪い値を測った時刻
	Value      float64   `json:"value,omitempty"`    // 最後に見た悪い値（資源の指標と、守りの更新の数だけ）
	Held       bool      `json:"held,omitempty"`     // もう件にしたか（線を下回っても、戻る線までは残す）。守りの更新では、自動で更新が入らない台か
}

// waitFrom は、続いた長さの数え始め。
func (t Track) waitFrom() time.Time {
	if t.WaitFrom.After(t.Since) {
		return t.WaitFrom
	}
	return t.Since
}

// DayUse は、ある日の最後に測った使用と空き。使用と空きの両方の欄がある測定だけを入れる（ReadDisks。欄の無い
// 測定を 0 として入れると、空きが無くなったように見える）。
type DayUse struct {
	MeasuredAt time.Time `json:"at"`
	UsedKB     int64     `json:"used_kb"`
	AvailKB    int64     `json:"avail_kb"`
}

// valid は、量として読めるか。両方 0 は、端末が量を読めなかったときの値。
func (d DayUse) valid() bool { return d.UsedKB >= 0 && d.AvailKB >= 0 && d.UsedKB+d.AvailKB > 0 }

// JobsState は、定時の仕事の記録を読めたか。
type JobsState uint8

const (
	JobsUnread  JobsState = iota // 調べていない
	JobsMissing                  // 記録が無い
	JobsBroken                   // 記録が壊れている
	JobsNoPlan                   // 動かす計画が書かれていない
	JobsRead                     // 読めた
)

// Jobs は、スケジューラが計画に書いた仕事の記録。
type Jobs struct {
	State JobsState
	Jobs  []Job
}

// Job は、定時の仕事 1 つ。
type Job struct {
	ID, Label    string
	Every        time.Duration // 続けて動く 2 回の間（時刻で動く仕事は、次の回までの長さ）
	PlannedAt    time.Time     // スケジューラが計画を書いた時刻。まだ 1 度も動く時刻が来ていないかを見る
	DueAt        time.Time     // 次に動くはずの時刻。実行中なら、動き始めた時刻
	StartedAt    time.Time     // 最後に動き始めた時刻
	FinishedAt   time.Time     // 最後に終わった時刻
	SucceededAt  time.Time     // 最後に成功した時刻
	Took         time.Duration // 最後に成功した回にかかった長さ
	FailingSince time.Time     // 失敗が続いている始まり
	Failures     int           // 失敗が続いている回数（起動し直しで打ち切られた回は数えない）
	Running      bool          // 実行中か
	Missed       int           // 続けて最後まで動けなかった回数（起動し直しで切られた・動く時刻に止まっていた）
	MissedSince  time.Time     // その最初の回の時刻
	NothingToDo  bool          // この構成には材料が無いと、最後の回が答えたか
}

// Notify は、知らせる側の記録。止まっている・判定に失敗し続けている・届いていない、を分ける。
type Notify struct {
	Read        bool      // 記録を調べたか（ファイルが無いだけなら true）
	EvaluatedAt time.Time // 判定が最後に成功した時刻
	DeliveredAt time.Time // 最後に届いた時刻
	FailedAt    time.Time // 全部の経路で届かなかった、最後の時刻
	// Every は、判定の間隔の設定。仕事の計画を読めないときに使う（分からなければ 0）。
	Every time.Duration
	// NoDestination は、知らせが起きうるのに知らせ先の無い決まりの数。Destination は、知らせ先のある決まりが 1 つでもあるか。
	NoDestination int
	Destination   bool
}
