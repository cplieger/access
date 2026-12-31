package account

import (
	"testing"
	"time"
)

// TestMailShare: one within the pause and most within the window; one that never came is
// given back alone, and whoever had none for a window is forgotten.
func TestMailShare(t *testing.T) {
	t.Parallel()
	l := mailShare{pause: time.Minute, window: time.Hour, most: 3}
	start := time.Unix(1_800_000_000, 0)
	at := func(m int) time.Time { return start.Add(time.Duration(m) * time.Minute) }
	took := func(m int, want time.Time) {
		t.Helper()
		if got := l.take(7, at(m)); !got.Equal(want) {
			t.Errorf("take at minute %d = %v, want %v", m, got.Sub(start), want.Sub(start))
		}
	}
	took(0, at(0))
	took(0, at(1)) // too soon
	took(1, at(1))
	took(2, at(2))
	took(3, at(60)) // the window has its three
	l.giveBack(7, at(1))
	took(3, at(3))
	took(4, at(60)) // two of the first three still count
	l.prune(at(62))
	if len(l.of) != 1 {
		t.Error("somebody who had a mail within the hour is forgotten")
	}
	l.prune(at(63))
	if len(l.of) != 0 {
		t.Error("somebody who had none for an hour is kept")
	}
}
