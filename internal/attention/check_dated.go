package attention

import (
	"encoding/json"
	"time"
)

// 証明書と控え。どちらも、最後に読めた日付から決める。悪いと分かった物は、直った値が届くまで残る（lastRead）。

// judgeCert は、証明書の期限を決める。
//
// 残りは、期限からいまの時刻で数え直す。端末が数えた残り日数は、収集が止まると減らなくなるので使わない。収集が止まったあとに
// 期限が近づいたときも件にする（更新できたかは分からない。正常とは言えない）。
func judgeCert(s scene, m *Machine) Verdict {
	cert, at, latest := lastRead(m, CheckCert, collectorSSL, readCert)
	var before certReading
	if json.Unmarshal(m.Usable[CheckCert].Raw, &before) == nil {
		cert = cert.after(before) // 記録に入れる前の値も、記録と同じに読む
	}
	fresh := latest && recent(s.at, at, staleDaily)
	left := cert.Expiry.Sub(s.at)
	near := left < certLine || cert.RenewFailed && left <= certFailedLine
	switch {
	case at.IsZero() || !near && !fresh:
		v := m.missing(CheckCert)
		if arrived := m.Latest[collectorSSL]; !latest && CollectorObject(arrived.Raw) && recent(s.at, arrived.MeasuredAt, staleDaily) {
			v.Note = noteNoExpiry
		}
		return v
	case !near:
		return Verdict{State: OK, MeasuredAt: at, Note: noteCert(cert, left)}
	}
	v := Verdict{
		State: Act, Urgency: Later, KindTitle: "証明書の期限が近づいています", MeasuredAt: at, Due: cert.Expiry,
		Note: noteCert(cert, left) + valueTime(s.now, at, fresh), Title: titleCert(m.Name, cert, left), Detail: detailCert(s.now, cert, left, at, fresh),
	}
	switch {
	case left <= 24*time.Hour:
		v.Urgency = Today
	case left <= 7*24*time.Hour:
		v.Urgency = Soon
	}
	if cert.expired(left) {
		v.KindTitle, v.Since = "証明書が切れています", cert.Expiry
	}
	return v
}

// expired は、期限が切れたか。時刻の無い期限は、その日が終わるまで、切れたとは言い切らない。
func (c certReading) expired(left time.Duration) bool {
	if c.DateOnly {
		return left <= -24*time.Hour
	}
	return left <= 0
}

// judgeBackup は、控えの写しが新しいかを決める。控えが古いかは、写しを見た時刻で決めてある（readBackup）。
func judgeBackup(s scene, m *Machine) Verdict {
	backup, at, latest := lastRead(m, CheckBackup, collectorBackup, readBackup)
	fresh := latest && recent(s.at, at, staleDaily)
	switch {
	case at.IsZero() || !backup.Old && !fresh:
		v := m.missing(CheckBackup)
		if arrived := m.Latest[collectorBackup]; !latest && CollectorObject(arrived.Raw) && recent(s.at, arrived.MeasuredAt, staleDaily) {
			v.Note = noteNoBackupPlace
			if b, _ := readBackup(arrived); b.strange {
				v.Note = noteBackupDate
			}
		}
		return v
	case !backup.Old:
		return Verdict{State: OK, MeasuredAt: at, Note: noteBackup(s.now, backup)}
	}
	return Verdict{
		State: Act, Urgency: Today, KindTitle: "新しいバックアップがありません", MeasuredAt: at, Since: backup.Newest,
		Note: noteBackup(s.now, backup) + valueTime(s.now, at, fresh), Title: titleBackup(m.Name, backup), Detail: detailBackup(s.now, backup, at, fresh),
	}
}
