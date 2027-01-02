package holds

import (
	"context"
	"errors"
	"testing"
)

func TestEndUserButKeys(t *testing.T) {
	t.Parallel()
	var r Registry
	over := errors.New("over")
	for name, tc := range map[string]struct {
		credential string
		user       int64
		ended      bool
	}{
		"their_session":       {SessionCredential("a"), 7, true},
		"their_api_key":       {KeyCredential(1), 7, false},
		"somebody_elses":      {SessionCredential("b"), 8, false},
		"another_way_of_ours": {"bypass", 7, true},
	} {
		ctx, cancel := context.WithCancelCause(t.Context())
		if got := r.Register(&Entry{Cancel: cancel, Credential: tc.credential, UserID: tc.user}, 1); got != Registered {
			t.Fatalf("Register(%s) = %v", name, got)
		}
		defer func() {
			if ended := errors.Is(context.Cause(ctx), over); ended != tc.ended {
				t.Errorf("%s ended: %t, want %t", name, ended, tc.ended)
			}
		}()
	}
	r.EndUserButKeys(7, over)
}
