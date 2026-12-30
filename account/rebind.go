package account

import (
	"context"

	"github.com/cplieger/access"
)

// rebindIn is every binding of method to u inside tx: it deletes the
// method's failure record and journals the lock it
// ends through addCleared, by actor: a locked authenticator is usable again
// only once it is bound again (NIST SP 800-63B-4 sec. 3.2.2).
func (s *Service) rebindIn(ctx context.Context, tx Tx, j *journal, u *access.User, method access.Method, actor EventActor) error {
	name := failureName(s.failureMAC(), u.ID, u.Username)
	rec, err := failureIn(ctx, tx, FailureRef{Name: name, Method: method})
	if err != nil {
		return err
	}
	if err := tx.DeleteAuthFailures(ctx, name, []access.Method{method}); err != nil {
		return err
	}
	if rec.Locked {
		rec.Method = method
		s.addCleared(j, u.ID, &rec, actor)
	}
	return nil
}

// addCleared adds the entries of the lock a binding deleted:
// EventMethodLocked when the sweep had not reported it, then
// EventMethodReenabled.
func (s *Service) addCleared(j *journal, userID int64, lock *FailureCount, actor EventActor) {
	if lock.Unreported {
		j.add(Event{Kind: EventMethodLocked, At: lock.LockedAt, UserID: userID, Method: lock.Method})
	}
	j.add(Event{Kind: EventMethodReenabled, At: s.now(), UserID: userID, Method: lock.Method, Actor: actor})
}
