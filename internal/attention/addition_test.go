package attention

import (
	"strings"
	"testing"
	"time"
)

// 足した項目の答えは、証拠と新しさがそろったときだけ信じる。見出しと「正常」の文にも入れる。
func TestAdditionsNeedEvidence(t *testing.T) {
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.FixedZone("", 9*3600))
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	act := Finding{Key: "a", State: Act, Urgency: Soon, Title: "x", MeasuredAt: ago(time.Hour)}
	with := func(change func(*Finding)) Finding { f := act; change(&f); return f }
	for name, c := range map[string]struct {
		in    Finding
		state State
		note  string
	}{
		"act":            {act, Act, ""},
		"ok":             {Finding{State: OK, MeasuredAt: now}, OK, ""},
		"stopped is act": {with(func(f *Finding) { f.State = Stopped }), Act, ""},
		"no time":        {with(func(f *Finding) { f.MeasuredAt = time.Time{} }), Unknown, noteNoEvidence},
		"old":            {with(func(f *Finding) { f.MeasuredAt = ago(25 * time.Hour) }), Unknown, noteOld},
		"old ok":         {Finding{State: OK, MeasuredAt: ago(25 * time.Hour)}, Unknown, noteOld},
		"future":         {with(func(f *Finding) { f.MeasuredAt = now.Add(time.Hour) }), Unknown, noteClockOff},
		"no title":       {with(func(f *Finding) { f.Title = " " }), Unknown, noteAppNoTitle},
		"empty":          {Finding{}, Unknown, noteMissing},
		"off":            {Finding{State: Off}, Off, ""},
	} {
		if got := c.in.settle(now, 24*time.Hour); got.State != c.state || !strings.HasPrefix(got.Note, c.note) {
			t.Errorf("%s: %v %q", name, got.State, got.Note)
		}
	}
}

func TestAdditionsInTheHeadline(t *testing.T) {
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.FixedZone("", 9*3600))
	ok := Finding{Key: "a", Company: Company{ID: "alpha"}, State: OK, MeasuredAt: now}
	bad := Finding{Key: "b", Company: Company{ID: "beta", Name: "Beta"}, State: Unknown}
	view := func(v Viewer, findings ...Finding) View {
		machine := Machine{ID: "alpha-1", Name: "host-1", Company: Company{ID: "alpha"}, Report: ReportFacts{LastAt: now, Line: 15 * time.Minute}}
		in := Input{Now: now, Machines: []Machine{machine}, Additions: []Addition{{ID: "x", Label: "上限", ValidFor: time.Hour, Findings: findings}}}
		return examine(in, table{}).For(v)
	}
	all, alpha := Viewer{All: true}, Viewer{Company: "alpha"}
	if got := view(all, ok); got.Headline.Kind != KindQuiet || got.OKText != "上限は正常です" {
		t.Errorf("ok: %+v %q", got.Headline, got.OKText)
	}
	if got := view(all, ok, bad); got.Headline.Text != headlineQuietElsewhere(1) || got.Headline.AllClear || got.OKText != "" || got.Unknown[0].Machine.Name != "Beta" {
		t.Errorf("unknown: %+v %q %+v", got.Headline, got.OKText, got.Unknown)
	}
	if got := view(alpha, ok, bad); got.Headline.Kind != KindQuiet || got.Counts.Elsewhere != 0 {
		t.Errorf("the other tenant's finding shows: %+v", got)
	}
	if got := view(all, bad, bad); len(got.Unknown) != 1 || got.Counts.Elsewhere != 1 {
		t.Errorf("the same reason twice: %+v", got.Unknown)
	}
	if got := view(all); got.Headline.Kind != KindQuietUnknown || got.Unknown[0].Note != noteNoAnswer {
		t.Errorf("no answer at all: %+v %+v", got.Headline, got.Unknown)
	}
	hidden := Viewer{All: true, Hidden: map[string]bool{"app:x": true}}
	if got := view(hidden, bad); got.Scope.HiddenChecks != 1 || got.Headline.AllClear || len(got.Unknown) != 0 {
		t.Errorf("hidden: %+v", got)
	}
}

func TestSafeHref(t *testing.T) {
	for href, want := range map[string]bool{
		"?view=home&page=x": true, "/app/x": true, "": false, "//example.com": false, "/\\example.com": false,
		"https://example.com": false, "javascript:alert(1)": false, "/\t/example.com": false, "x": false,
	} {
		if SafeHref(href) != want {
			t.Errorf("SafeHref(%q) = %v", href, !want)
		}
	}
}

// 場所ごとに測った時刻が違っても、古い答えは 1 つの「分からない」にまとまる。
func TestOldAdditionsAreOneUnknownPlace(t *testing.T) {
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	var findings []Finding
	for i := range 20 {
		findings = append(findings, Finding{State: OK, MeasuredAt: now.Add(-48*time.Hour - time.Duration(i)*time.Minute)})
	}
	in := Input{Now: now, Additions: []Addition{{ID: "x", Label: "上限", ValidFor: time.Hour, Findings: findings}}}
	if got := examine(in, table{}).For(Viewer{All: true}); got.Counts.Elsewhere != 1 {
		t.Errorf("%d places", got.Counts.Elsewhere)
	}
}
