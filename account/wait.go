package account

import "time"

// The wait on a name under attack. From the tenth wrong password in a row by new browsers
// each one doubles the time in which no further one is looked at, so whoever never stops
// gets about two tries a day, and the lock at FailureCap comes after weeks and not hours.
const (
	attackFrom  = 10
	firstWait   = 30 * time.Second
	longestWait = 12 * time.Hour
)

// waitAfter is the wait after count wrong passwords in a row.
func waitAfter(count int) time.Duration {
	doublings := count - attackFrom
	switch {
	case doublings < 0:
		return 0
	case doublings > 10: // past it 30 seconds are longer than longestWait
		return longestWait
	}
	return firstWait << doublings
}

// waitUntil is the end of the wait that f's failures ask for, zero for none: a password
// that has failed too seldom, or is locked. The clock may have been set back since the last
// one, and then nobody waits.
func (f *FailureCount) waitUntil(now time.Time) time.Time {
	until := f.LastAt.Add(waitAfter(f.Count))
	if f.Locked || now.Before(f.LastAt) || !now.Before(until) {
		return time.Time{}
	}
	return until
}
