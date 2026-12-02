package account

import "sync"

// inFlight counts the operations admitted and not yet returned, until
// close refuses every later one. A sync.WaitGroup does not fit: an Add
// racing a Wait at zero is a misuse, and admission must be refused from
// the close on.
type inFlight struct {
	idle   chan struct{} // closed once closed is set and n is 0
	n      int
	mu     sync.Mutex
	closed bool
}

// enter admits one operation, false from close on; an admitted one calls
// leave once it returns.
func (f *inFlight) enter() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	f.n++
	return true
}

// leave ends one admitted operation.
func (f *inFlight) leave() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n--
	if f.closed && f.n == 0 {
		close(f.idle)
	}
}

// close refuses every later enter and answers a channel closed once no
// admitted operation is left.
func (f *inFlight) close() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		f.idle = make(chan struct{})
		if f.n == 0 {
			close(f.idle)
		}
	}
	return f.idle
}
