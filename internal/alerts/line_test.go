package alerts

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ishizakahiroshi/heartdesk/internal/config"
)

func TestLineNotifier(t *testing.T) {
	type sent struct {
		path, auth, to, text string
	}
	var got []sent
	code := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			To       string `json:"to"`
			Messages []struct{ Type, Text string }
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil || len(body.Messages) != 1 || body.Messages[0].Type != "text" {
			t.Errorf("body %s: %v", raw, err)
			return
		}
		got = append(got, sent{r.URL.Path, r.Header.Get("Authorization"), body.To, body.Messages[0].Text})
		if code == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"message":"to: U-made-up"}`))
	}))
	defer srv.Close()
	var logged bytes.Buffer
	defer log.SetOutput(log.Writer()) // いまの出力先を先に覚える
	log.SetOutput(&logged)

	l := newLineNotifier()
	l.apiBase = srv.URL
	cfg := &config.AppConfig{Line: config.LineConfig{To: "U-made-up", ChannelAccessToken: "made-up-token"}}

	// 設定が無い・片方だけなら、送らない。「送り先が無い」と答える。
	l.Prepare(nil)
	for _, half := range []config.LineConfig{{}, {To: "U-made-up"}, {ChannelAccessToken: "made-up-token"}} {
		l.Prepare(&config.AppConfig{Line: half})
		if l.HasDestination("access_changed") || l.Notify("access_changed", "x") != (DeliveryResult{}) {
			t.Errorf("%+v was used", half)
		}
	}

	l.Prepare(cfg)
	if r := l.Notify("access_changed", "鍵が変わりました"); !r.Attempted || !r.Delivered {
		t.Errorf("result %+v", r)
	}
	if want := (sent{"/v2/bot/message/push", "Bearer made-up-token", "U-made-up", "鍵が変わりました"}); len(got) != 1 || got[0] != want {
		t.Errorf("sent %+v, want %+v", got, want)
	}
	// すぐ見なくてよい物は、書かなければ送らない。書けば、書いた物だけを送る。
	if l.HasDestination("cpu_high") || l.Notify("cpu_high", "x").Attempted {
		t.Error("cpu_high was sent without being asked for")
	}
	for _, rule := range lineDefaultRules {
		if !l.HasDestination(rule) || DefaultRules()[rule].Enabled != true {
			t.Errorf("%s is not sent, or is not a rule that is on by default", rule)
		}
	}
	cfg.Line.Rules = []string{"cpu_high"}
	l.Prepare(cfg)
	if !l.HasDestination("cpu_high") || l.HasDestination("access_changed") {
		t.Error("rules was not followed")
	}

	got = nil
	l.Notify("cpu_high", strings.Repeat("長", 2*lineMaxRunes))
	if n := utf8.RuneCountInString(got[0].text); n != lineMaxRunes+1 {
		t.Errorf("%d characters", n)
	}

	// 断られたら、送れなかったと返す。別の場所へは送り直さない。鍵と返事の中身を記録に残さない。
	for _, code = range []int{http.StatusFound, http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusInternalServerError} {
		got = nil
		if r := l.Notify("cpu_high", "x"); !r.Attempted || r.Delivered || len(got) != 1 {
			t.Errorf("%d: %+v after %d requests", code, r, len(got))
		}
	}
	srv.Close()
	if r := l.Notify("cpu_high", "x"); !r.Attempted || r.Delivered {
		t.Errorf("no answer: %+v", r)
	}
	if text := logged.String(); strings.Contains(text, "made-up") || !strings.Contains(text, "HTTP 429") {
		t.Errorf("log: %s", text)
	}
}

// heartdesk が自分で持つ経路なので、登録しなくても使われる。設定が無ければ「届け先なし」のまま。
func TestLineIsBuiltIn(t *testing.T) {
	defer prepareNotifiers(nil)
	prepareNotifiers(&config.AppConfig{})
	if got := destinationFor(AlertRules{}, "access_changed"); got != DestinationNone {
		t.Errorf("without settings: %v", got)
	}
	prepareNotifiers(&config.AppConfig{Line: config.LineConfig{To: "U-made-up", ChannelAccessToken: "made-up-token"}})
	if got := destinationFor(AlertRules{}, "access_changed"); got != DestinationSet {
		t.Errorf("with settings: %v", got)
	}
}
