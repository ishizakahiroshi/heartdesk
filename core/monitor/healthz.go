package monitor

import (
	"encoding/json"
	"net/http"

	"github.com/ishizakahiroshi/heartdesk/internal/alerts"
)

// HealthzHandler は死活監視用の最小エンドポイント（GET/HEAD /healthz）。
//
// 認証なしで 200 と固定の JSON を返す。バージョン・設定・パス・ホスト名などの
// 情報は一切含めない（外形監視・ロードバランサ・コンテナの死活確認専用）。
// ルーティングは main.go でセッション認証のミドルウェアを通さずに登録する。
func HealthzHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

// DutyHandler は、この中央が知らせる役をしているかを返す（GET/HEAD /healthz/duty。認証なし）。
// もう 1 台の中央が、自分の知らせを控えてよいかを決めるのに使う。
//
// 返すのは、役・評価が最後に成功した時刻・知らせ先があるか・起動ごとに変わる印と、1 日の数の上限のために
// 待たせている知らせの印だけ（internal/alerts の Duty）。名前・宛先・知らせの中身は返さないが、
// 待たせている知らせの印は、端末の ID を知っている人には言い当てられる。もう 1 台の中央だけに見せる。
func DutyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		return
	}
	duty := alerts.ReadDuty()
	duty.WallDestination = wallHasDestination(LoadWallSettings())
	_ = json.NewEncoder(w).Encode(duty)
}
