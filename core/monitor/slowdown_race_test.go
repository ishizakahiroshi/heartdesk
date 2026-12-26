//go:build race

package monitor

// slowdown は、時間を測る試験の上限に掛ける数（競合の検査は 5〜10 倍遅い）。
const slowdown = 10
