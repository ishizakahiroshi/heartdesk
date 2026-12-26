package attention

import "time"

// 日数と時間の線。判定が使う数は、ここだけに書く。
// 報告が止まったとみなす長さは設定（[agent_health]）、メモリ・ディスク・動きの重さの線と秒数は知らせの設定
// （alert_rules.json）で決めた物を、材料として受け取る。
const (
	// ValidFor は、返事を作った時刻から、画面がその返事を信じてよい長さ。
	// 過ぎたら、画面が自分で「いまの状態は分かりません」に変える。
	ValidFor = 180 * time.Second
	// futureMargin より先の時刻は、時計がおかしいので「分からない」にする。
	futureMargin = 5 * time.Minute
	// KeepWatching は、見張り自身の設定にも集約の鍵にも無いのに報告を受け付けていた台を、黙ったあとも
	// 見ている台として判定する長さ。過ぎたら、設定に無い台の数にだけ入れる。その台の会社の見張りへ移した台が、
	// この見張りに残った設定の写しと昔の報告のために、いつまでも「止まっています」と出ないようにする。
	KeepWatching = 30 * 24 * time.Hour

	// staleResource は、メモリ・ディスク・動きの重さ・サービスの値を「古い」とみなす長さ。端末はどれも 5 分ごとに送る。
	staleResource = 30 * time.Minute
	// staleOnChange は、変わったときだけ送る設定の台の、サービスの値を「古い」とみなす長さ。変わらなくても、1 日 1 回は
	// 全部を送り直す（時刻は台ごとに決まっている）。1 回抜けただけで「分からない」にしない。
	staleOnChange = 36 * time.Hour
	// sustainSlack は、線を超えて続いた長さに足す余り。知らせの判定は、受け取ってから少しあとの時刻で数えるので、ちょうどの
	// 回に 1 秒足りないと、知らせが鳴ったのに、次の報告まで件が出ない。
	sustainSlack = 5 * time.Second
	// fullPercent 以上のメモリとディスクは、線を超えてからの秒数を待たない。
	fullPercent = 97
	// serviceTimes と serviceWait は、止まったサービスを件にするまで。続けて測ってこの回数か、最初に見えてから
	// この長さが過ぎても直った値が来ないとき（変わったときだけ送る台では、2 回目が来ない）。
	serviceTimes = 2
	serviceWait  = 10 * time.Minute
	// UnreadLimit より長く測れなかった指標は、超えたままだったとみなさず、数え直す。報告ごとの知らせの判定も、これを使う。
	UnreadLimit = time.Hour
	// GoneDiskKeep は、報告から消えたディスクの記録を残す長さ。すぐ消すと、抜き差しするたびに、初めて見る物になる。報告ごとの知らせの判定も、これを使う。
	GoneDiskKeep = 24 * time.Hour
	// missingLimit より長く、測るはずの値が届かなければ、台ごとに 1 件にする。
	missingLimit = 36 * time.Hour
	// missingNotice は、届いていないと気づいてから件にするまでの、いちばん短い長さ。何日も黙っていた台が戻った直後は、
	// 値がまだそろっていないだけなので、件にしない。
	missingNotice = 30 * time.Minute
	// missingNoticeDaily と missingNoticeOnChange は、台の報告を聞いていた間に、値が来ないことをこれだけ確かめるまで、件にしない
	// 長さ。台か見張りが止まっていた間は入れない。前の物は 1 時間ごとに送る値（1 回抜けても足りる長さ）、あとの物は、変わったとき
	// だけ送る台の、1 日 1 回しか送り直さない値。ほかの値は missingNotice。
	missingNoticeDaily    = 3 * time.Hour
	missingNoticeOnChange = 26 * time.Hour

	// staleDaily は、守りの更新・再起動待ち・証明書・控えの値を「古い」とみなす長さ。端末は 1 時間ごと、変わったときだけ送る
	// 設定では 1 日 1 回送る。1 回抜けただけで「分からない」にしない。
	staleDaily = 36 * time.Hour
	// staleList は、「更新は 0 件」と言う一覧を信じない長さ。一覧の取り直しは 1 日 1 回で、時刻が最大 12 時間ずれ、報告は
	// さらに遅れるので、36 時間では、何も起きていない日に「分からない」が出る。
	staleList = 48 * time.Hour
	// autoUpdateWait は、自動で更新が入る台の守りの更新を件にするまで。残っている状態がこれだけ続いたのを見たら、入っていない。
	// 台か見張りが止まっていた間は数えない（電源を切っていた間は、更新も入らない）。
	autoUpdateWait = 48 * time.Hour
	// fillLine より先に空きが無くなる場所は、件にしない。
	fillLine = 30 * 24 * time.Hour
	// もう件にした場所は、空きが fillClear までに無くなるなら残す。前の増え方で見て、その先なら fillRoom、増え方だけが収まったなら
	// fillCalm の間、続いたのを見てから消す。fillPlenty より先まで空いたら、すぐ消す。
	fillClear  = 45 * 24 * time.Hour
	fillPlenty = 90 * 24 * time.Hour
	fillRoom   = 24 * time.Hour
	fillCalm   = 72 * time.Hour
	// fillWindow は、増え方を見る長さ（これに届くまで、点を足す）。fillShortest より短い記録では、増え方を言わない。
	// fillGrownDays は、そのうち増えた回数。測った回数が少なければ、全部増えたとき。
	fillWindow    = 7 * 24 * time.Hour
	fillShortest  = 5 * 24 * time.Hour
	fillGrownDays = 4
	// fillStep より近い 2 つの測定は、1 つにする（短い間の小さな動きを、1 日の速さに直して大きく見せない）。
	fillStep = 12 * time.Hour
	// fillKeep は、測った日ごとの量を残す長さ。
	fillKeep = 9 * 24 * time.Hour
	// PastUses は、記録を始める前の報告を、どこまでさかのぼって読むか。
	PastUses = fillKeep
	// fillFarthest より先のことは、言わない。
	fillFarthest = 365 * 24 * time.Hour
	// notifyWait より長く、知らせるかどうかの判定が動いていなければ、止まっている（間隔の長い設定では、その 2 回分）。
	notifyWait = 15 * time.Minute
	// jobGrace は、定時の仕事が、動くはずの時刻を過ぎても終わらないのを待つ長さ。jobOften より短い間隔で動く仕事は、失敗が
	// この長さ続くまで、件にしない。
	jobGrace = time.Hour
	jobOften = 30 * time.Minute
	// jobFirstRun は、かかる長さがまだ分からない仕事の、初めての回が終わるのを、jobGrace に足して待つ長さ。
	jobFirstRun = 3 * time.Hour
	// undeliveredFor より前に届かなかった知らせは、もう言わない（知らせの少ない構成では、次に届くまで何か月もかかる）。
	undeliveredFor = 7 * 24 * time.Hour
	// certLine は、証明書の残りがこれより短ければ件にする線。自動更新が失敗しているときは certFailedLine から。
	certLine       = 14 * 24 * time.Hour
	certFailedLine = 30 * 24 * time.Hour
	// oldBackup は、いちばん新しい控えが、見た時刻よりこれだけ前なら件にする線。
	oldBackup = 36 * time.Hour
	// emptyBackup より小さいファイルは、中身の無い写し（バイト）。空の入力を圧縮したファイルは、gzip でも zstd でも、これより小さい。
	emptyBackup = 100
	// widestZone は、協定世界時と、いちばん離れた土地の時計の差。
	widestZone = 14 * time.Hour
)

// 「いつから」の記録に残す数と長さの上限。端末が変な物を送り続けても、記録を大きくしない。
const (
	maxTracks  = 64  // 1 台・1 項目あたりの相手（サービスの名前・ディスクの場所）の数
	maxSubject = 128 // 相手の名前の長さ（バイト）
	maxGone    = 48  // 外したドライブの数
)
