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

// TestAShareAndAClockSetBack: nobody waits until the clock is where it was. Two asked for
// at one moment may meet in the other order, and are two.
func TestAShareAndAClockSetBack(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	l := mailShare{pause: 5 * time.Minute, window: 24 * time.Hour, most: 2}
	if got := l.take(1, at); !got.Equal(at) {
		t.Fatalf("the first = %v, want at once", got)
	}
	if got := l.take(1, at.Add(-time.Second)); !got.Equal(at.Add(5 * time.Minute)) {
		t.Errorf("one asked for a second before = %v, want five minutes after the first", got)
	}
	back := at.Add(-30 * 24 * time.Hour)
	for i := range 2 {
		now := back.Add(time.Duration(i) * 5 * time.Minute)
		if got := l.take(1, now); !got.Equal(now) {
			t.Errorf("number %d after the clock was set back = %v, want at once", i+1, got)
		}
	}
	if got := l.next(1, back.Add(time.Hour)); !got.Equal(back.Add(24 * time.Hour)) {
		t.Errorf("a third = %v, want a day after the first of the two", got)
	}
}
