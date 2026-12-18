package account

import (
	"context"

	"github.com/cplieger/access"
)

// rebindIn is every binding of method to u inside tx: it deletes the
// method's failure records in both trust contexts and journals each lock it
// ends through addCleared, by actor: a locked authenticator is usable again
// only once it is bound again (NIST SP 800-63B-4 sec. 3.2.2).
func (s *Service) rebindIn(ctx context.Context, tx Tx, j *journal, u *access.User, method access.Method, actor EventActor) error {
	name := failureName(s.failureMAC(), u.ID, u.Username)
	locks, err := lockedRecords(ctx, tx, name, method)
	if err != nil {
		return err
	}
	if err := tx.DeleteAuthFailures(ctx, name, []access.Method{method}); err != nil {
		return err
	}
	s.addCleared(j, u.ID, locks, actor)
	return nil
}

// lockedRecords reads name's locked records of method inside tx, untrusted
// before trusted.
func lockedRecords(ctx context.Context, tx Tx, name string, method access.Method) ([]FailureCount, error) {
	var locks []FailureCount
	for _, trusted := range []bool{false, true} {
		ref := FailureRef{Name: name, Method: method, Trusted: trusted}
		rec, found, err := tx.AuthFailure(ctx, ref)
		if err != nil {
			return nil, err
		}
		if found && rec.Locked {
			rec.FailureRef = ref
			locks = append(locks, rec)
		}
	}
	return locks, nil
}

// addCleared adds the entries of the locks a binding deleted:
// EventMethodLocked for each the sweep had not reported, then
// EventMethodReenabled per lock.
func (s *Service) addCleared(j *journal, userID int64, locks []FailureCount, actor EventActor) {
	for i := range locks {
		if locks[i].Unreported {
			j.add(Event{Kind: EventMethodLocked, At: locks[i].LockedAt, UserID: userID, Method: locks[i].Method, Trusted: locks[i].Trusted})
		}
	}
	at := s.now()
	for i := range locks {
		j.add(Event{Kind: EventMethodReenabled, At: at, UserID: userID, Method: locks[i].Method, Trusted: locks[i].Trusted, Actor: actor})
	}
}
