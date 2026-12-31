package accesstest

import (
	"testing"

	"github.com/cplieger/access/internal/signinproof"
)

// SolveTask returns the proof of a task of account's Service.SignInTask, as the sign-in
// page works it out. It takes a second or two of one CPU.
func SolveTask(tb testing.TB, task string) (proof string) {
	tb.Helper()
	proof, ok := signinproof.Solve(task)
	if !ok {
		tb.Fatalf("accesstest: %q is no task that can be solved", task)
	}
	return proof
}
