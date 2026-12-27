package account

import (
	"runtime"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// TestPublishedCodeKeepsNoIssue pins the table's own copy of a published
// code: the issue it came from, which holds the shown code, is collected
// once its caller drops it, and the code stays live.
func TestPublishedCodeKeepsNoIssue(t *testing.T) {
	t.Parallel()
	now := time.Now()
	codes := newAdminCodes()
	if !codes.reserve(1, now) {
		t.Fatal("reserve on an empty table = false")
	}
	collected := func() <-chan struct{} {
		iss := &codeIssue{code: adminCode{user: 1, expires: now.Add(time.Hour)}, out: IssuedAdminCode{Code: access.NewSecret("shown")}}
		ch := make(chan struct{})
		runtime.AddCleanup(iss, func(done chan struct{}) { close(done) }, ch)
		codes.publish(1, iss.code)
		return ch
	}()
	deadline := time.After(30 * time.Second)
	for {
		runtime.GC()
		select {
		case <-collected:
			if codes.live(1, now) == nil {
				t.Error("the published code is not live once its issue was collected")
			}
			return
		case <-deadline:
			t.Fatal("the issue is still reachable while the table holds its code")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
