package account_test

import (
	"testing"
	"time"

	"github.com/cplieger/access"
)

// The security standard's rule 2.10: a page that is open in front of its person
// counts as a use, and confirms nobody.
func TestPagePresent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	alice := mustUser(t, f.mem, "alice@home", userRights)
	sess := liveSession(t, alice)
	sess.LastActivity, sess.AuthTime = time.Now().Add(-20*time.Minute), time.Now().Add(-time.Hour)
	p, _ := f.principalOf(t, &sess)
	before := storedSession(t, f.mem, alice.ID, sess.ID)
	if err := f.svc.PagePresent(access.Passive(t.Context()), p); err != nil {
		t.Fatalf("PagePresent = %v", err)
	}
	got := storedSession(t, f.mem, alice.ID, sess.ID)
	if time.Since(got.LastActivity) > time.Minute || !got.AuthTime.Equal(before.AuthTime) || !got.StepUpTime.IsZero() {
		t.Errorf("after it: last use %v, sign-in %v, step-up %v; want used now and the sign-in as it was", got.LastActivity, got.AuthTime, got.StepUpTime)
	}
}
