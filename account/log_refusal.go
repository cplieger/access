package account

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// RecordRefusal appends e, a refusal an HTTP layer or the app audited,
// as one EventRefused entry of LogClassRefusal in its own change: Refusal
// is e.Kind, Detail e.Reason, and Method, UserID, KeyID, the acting
// session and the address are e's. With UserID zero, e.Username names the
// subject when an account holds it. Each call counts against the address's
// window of Config.Limiter's Refusal rate: past it, the first refusal is
// recorded with Detail LogDetailRefusalsLimited and the rest of the window
// is dropped with nil, so a flood costs a bounded number of writes. The
// class's own cap (Config.LogMaxRefusals) bounds what it keeps and never
// evicts another class's entry. After Shutdown it answers
// ErrServiceClosed; a store error matches access.ErrAuthBackend.
func (s *Service) RecordRefusal(ctx context.Context, e access.AuditEvent) error { //nolint:gocritic // hugeParam: the event the audit hook received
	if s.closed.Load() {
		return ErrServiceClosed
	}
	ip, _ := netip.ParseAddr(e.IP) // an absent or unreadable address is recorded as none
	detail, ok := s.refusalDetail(ip, e.Reason)
	if !ok {
		return nil
	}
	// A refusal is no change of the request's own: it takes no tag, and
	// TrackChange's record keeps naming the request's last change.
	ctx = context.WithValue(ctx, changeKey{}, (*ChangeRecord)(nil))
	return s.change(ctx, origin{ip: ip}, func(tx Tx, j *journal) error {
		ev := Event{Kind: EventRefused, At: s.now(), Refusal: e.Kind, Method: e.Method, UserID: e.UserID, KeyID: e.KeyID}
		if ev.UserID == 0 && e.Username != "" {
			id, err := userIDByName(ctx, tx, e.Username)
			if err != nil {
				return err
			}
			ev.UserID = id
		}
		if e.SessionID != "" && ev.UserID != 0 {
			if err := j.refusalSession(ctx, tx, ev.UserID, e.SessionID); err != nil {
				return err
			}
			ev.Actor = EventActor{SessionID: e.SessionID, UserID: ev.UserID}
		}
		j.addDetail(ev, detail)
		return nil
	})
}

// userIDByName is the ID of the user named canonical, 0 for none.
func userIDByName(ctx context.Context, tx Tx, canonical string) (int64, error) {
	u, found, err := tx.UserByUsername(ctx, canonical)
	if err != nil || !found {
		return 0, err
	}
	return u.ID, nil
}

// refusalDetail counts one refusal against ip's recording window and
// answers the entry's detail: reason within the window,
// LogDetailRefusalsLimited for the first past it, and not ok for the rest.
func (s *Service) refusalDetail(ip netip.Addr, reason string) (string, bool) {
	err := s.limiter.Refusal(ratelimit.IPKey(ip))
	if err == nil {
		return reason, true
	}
	ref, ok := errors.AsType[*ratelimit.RefusedError](err)
	return LogDetailRefusalsLimited, ok && ref.First
}

// refusalSession caches the refused request's session as its entry's
// actor, as empty when the session is already gone.
func (j *journal) refusalSession(ctx context.Context, tx Tx, userID int64, id string) error {
	sessions, err := tx.SessionsByUserID(ctx, userID)
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(sessions, func(s access.Session) bool { return s.ID == id }); i >= 0 {
		j.actorSession(&sessions[i])
	} else {
		j.sessions[id] = shown{}
	}
	return nil
}
