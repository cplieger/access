package door

import (
	"context"
	"slices"
	"sync"
)

// live holds one context per session and key in use. It ends when the
// credential ends or what it may do changes, so an open connection never
// outlives a right.
type live struct {
	mu      sync.Mutex
	changes int // goes up with every end
	open    map[int64]*lived
}

type lived struct {
	ctx    context.Context
	end    context.CancelFunc
	person int64
}

func (l *live) now() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.changes
}

// context is the credential's context, false when something ended since the
// caller asked now: what it read in between may be old, so it reads again.
func (l *live) context(parent context.Context, credential, person int64, since int) (context.Context, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.changes != since {
		return nil, false
	}
	if e := l.open[credential]; e != nil {
		return e.ctx, true
	}
	ctx, end := context.WithCancel(parent)
	if l.open == nil {
		l.open = map[int64]*lived{}
	}
	l.open[credential] = &lived{ctx, end, person}
	return ctx, true
}

// end ends the contexts of these sessions, keys and people. It runs after
// the save that changed them.
func (l *live) end(ids []int64) {
	if len(ids) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes++
	for credential, e := range l.open {
		if slices.Contains(ids, credential) || slices.Contains(ids, e.person) {
			e.end()
			delete(l.open, credential)
		}
	}
}

func (l *live) credentials() []int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	ids := make([]int64, 0, len(l.open))
	for id := range l.open {
		ids = append(ids, id)
	}
	return ids
}
