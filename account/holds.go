package account

import (
	"fmt"

	"github.com/cplieger/access"
	heldreqs "github.com/cplieger/access/internal/holds"
)

// The refusals a recheck gives a held credential an event deleted: the
// session's token or the key no longer resolves.
var (
	errHeldSessionGone = fmt.Errorf("%w: %w", access.ErrUnauthenticated, access.ErrSessionNotFound)
	errHeldKeyGone     = &access.InvalidCredentialError{Err: access.ErrInvalidAPIKey, Method: access.MethodAPIKey}
)

// committed ends the holds each of a commit's events ends, and those of the
// sessions whose caps it lowered, then logs and delivers the events in order. Every
// end runs before the first delivery, so no OnEvent publish reaches a
// stream the commit ended.
func (s *Service) committed(entries []LogEntry, lowered []string) {
	reg := heldreqs.Of(s.authn)
	for i := range entries {
		endHolds(reg, &entries[i].Event)
	}
	reg.EndSessions(lowered, fmt.Errorf("%w: session timeouts lowered", access.ErrHoldEnded))
	for i := range entries {
		s.logEvent(&entries[i])
		s.deliver(entries[i].Event)
	}
}

// endHolds ends the holds ev's kind ends. A session or key end wraps the
// refusal the held credential's next recheck would give; a user end wraps
// none, as Authenticator.EndHolds, since that user's credentials may still
// verify.
func endHolds(reg *heldreqs.Registry, ev *Event) {
	switch holdScopeOf(ev.Kind) {
	case holdsKept:
	case holdsOfSessions:
		reg.EndSessions(ev.SessionIDs, fmt.Errorf("%w: %s: %w", access.ErrHoldEnded, ev.Kind, errHeldSessionGone))
	case holdsOfKey:
		reg.EndKey(ev.KeyID, false, fmt.Errorf("%w: %s: %w", access.ErrHoldEnded, ev.Kind, errHeldKeyGone))
	case holdsButKeys:
		reg.EndUserButKeys(ev.UserID, fmt.Errorf("%w: %s", access.ErrHoldEnded, ev.Kind))
	default:
		reg.EndUser(ev.UserID, false, fmt.Errorf("%w: %s", access.ErrHoldEnded, ev.Kind))
	}
}
