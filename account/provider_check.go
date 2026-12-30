package account

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

const (
	// askEvery is how old an answer of the provider about somebody gets while
	// they use the app, and askAgain how soon it is asked again after none.
	askEvery = time.Hour
	askAgain = 5 * time.Minute
	// dayUnasked ends the sign-ins of somebody who cannot be asked about, since
	// the provider last said that they are there (the standard's rule 2.5).
	dayUnasked = 24 * time.Hour
	// weekUnanswered is how long the provider may be away before nobody it sent
	// stays signed in, and how long the API keys of somebody who cannot be asked
	// about go on.
	weekUnanswered = 7 * 24 * time.Hour
)

// standing is what a ProviderCheck says at one moment.
type standing struct {
	next         time.Time   // when to look again
	why          access.Away // of sessionsOver, empty for a day that ran out
	ask          bool        // the provider is to be asked now
	sessionsOver bool        // the sign-ins that came through the provider end
	keysOver     bool        // a managed account's API keys rest
}

// standingOf reads p at now. asks reports that the app asks its provider, and
// groupRule that OIDCAdmission names a claim: without one a provider says yes
// about somebody from whom only this app was taken, whom its sign-in page alone
// turns away.
func standingOf(p *ProviderCheck, now time.Time, asks, groupRule bool) standing {
	st := standing{next: now.Add(askEvery)}
	var sessions, keys time.Time // zero for no end
	switch usable := p.Key != "" && (p.KeyUntil.IsZero() || now.Before(p.KeyUntil)); {
	case !asks:
		sessions = p.GoodAt.Add(dayUnasked)
	case !usable:
		sessions, keys = p.GoodAt.Add(dayUnasked), laterOf(p.GoodAt, p.SilentSince).Add(weekUnanswered)
	default:
		if !p.SilentSince.IsZero() {
			sessions, keys, st.why = p.SilentSince.Add(weekUnanswered), p.SilentSince.Add(weekUnanswered), access.AwayUnreachable
		}
		at := p.nextQuestion(now)
		st.ask = !now.Before(at)
		st.next = earlierOf(st.next, at)
	}
	if day := p.SignedInAt.Add(dayUnasked); !groupRule && (sessions.IsZero() || day.Before(sessions)) {
		sessions, st.why = day, ""
	}
	for _, end := range []struct {
		at   time.Time
		over *bool
	}{{sessions, &st.sessionsOver}, {keys, &st.keysOver}} {
		if end.at.IsZero() {
			continue
		}
		if *end.over = !now.Before(end.at); !*end.over {
			st.next = earlierOf(st.next, end.at)
		}
	}
	return st
}

// nextQuestion is when p's key may be asked with next. A last question in the
// future is one of a clock that has been set back.
func (p *ProviderCheck) nextQuestion(now time.Time) time.Time {
	at := p.AskedAt.Add(askEvery)
	switch {
	case p.AskedAt.IsZero(), p.AskedAt.After(now):
		at = now
	case !p.SilentSince.IsZero():
		at = p.AskedAt.Add(askAgain)
	}
	return laterOf(at, p.KeyFrom)
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func earlierOf(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// seenIn notes that the provider has just let u in. With key, the one to ask
// with later, the one before is over; a provider may give none at a sign-in where
// it gave one before, as Google does. What rested while u was away works again.
func (s *Service) seenIn(ctx context.Context, tx Tx, u *access.User, key wiring.OIDCKey) error {
	rec, _, err := tx.ProviderCheckByUserID(ctx, u.ID)
	if err != nil {
		return err
	}
	now := s.now()
	rec.UserID, rec.SignedInAt, rec.GoodAt, rec.AskedAt, rec.SilentSince = u.ID, now, now, time.Time{}, time.Time{}
	if key.Sealed != "" {
		rec.Key, rec.KeyFrom, rec.KeyUntil, rec.Sent, rec.Tried = key.Sealed, key.From, key.Until, false, false
	}
	if err := tx.SetProviderCheck(ctx, rec); err != nil || u.Away == "" {
		return err
	}
	u.Away = ""
	return tx.UpdateUser(ctx, u)
}

// restsIn reports whether the keys and invitations of u rest, since the provider
// that manages them alone lets them in no more. An account that got a way in of
// its own since, or an app without its provider, looks at none of it.
func restsIn(ctx context.Context, tx Tx, r *opRules, u *access.User) (bool, error) {
	if u.Away == "" || r.oidcOff != nil {
		return false, nil
	}
	return managedIn(ctx, tx, u)
}

// question is what the save before it found: whether the provider is to be asked
// about a person, and with what.
type question struct {
	next   time.Time // when to look again, where there is nothing to do
	ops    wiring.OIDCOps
	key    string // the one it went out with, then the one that came back
	claims []string
	rec    ProviderCheck
	first  bool // key had never left before
	ask    bool
	over   bool // something has ended by the clock
}

// questionIn reads whether userID is to be asked about. Nobody is of whom
// nothing hangs on the answer: an owner, and an account with a way in of its own
// that has no sign-in from the provider.
func (s *Service) questionIn(ctx context.Context, tx Tx, userID int64) (question, error) {
	now := s.now()
	q := question{next: now.Add(askEvery)}
	r, u, err := s.askableIn(ctx, tx, userID)
	if err != nil || u == nil {
		return q, err
	}
	rec, found, err := tx.ProviderCheckByUserID(ctx, userID)
	if err != nil || !found {
		return q, err
	}
	st := standingOf(&rec, now, r.oidc.Ask != nil, r.OIDCAdmission.Claim != "")
	q.next, q.ask, q.over = st.next, st.ask, st.sessionsOver || st.keysOver
	q.ops, q.claims, q.key, q.first, q.rec = r.oidc, pendingClaimNames(&r.Rules), rec.Key, !rec.Sent, rec
	return q, nil
}

// askableIn is userID, with the Rules, when something hangs on the provider's
// word about them, else nil.
func (s *Service) askableIn(ctx context.Context, tx Tx, userID int64) (opRules, *access.User, error) {
	r, err := s.loadRulesIn(ctx, tx)
	if err != nil || r.oidcOff != nil {
		return r, nil, err
	}
	u, found, err := tx.UserByID(ctx, userID)
	if err != nil || !found || !u.Enabled || isOwner(u) || u.OIDC.IsZero() || u.Away != "" {
		return r, nil, err
	}
	managed, err := managedIn(ctx, tx, u)
	if err != nil || managed {
		return r, u, err
	}
	sessions, err := tx.SessionsByUserID(ctx, userID)
	if err != nil || !slices.ContainsFunc(sessions, viaProvider) {
		return r, nil, err
	}
	return r, u, nil
}

func viaProvider(sess access.Session) bool { return sess.ViaProvider }

// askAbout asks the provider about userID when it is time to, and applies what it
// says and what the clock ends.
func (s *Service) askAbout(ctx context.Context, userID int64) (asked, error) {
	q, err := read(ctx, s, func(tx Tx) (question, error) { return s.questionIn(ctx, tx, userID) })
	if err == nil && q.ask {
		q, err = s.askedNow(ctx, userID)
	}
	if err != nil || !q.ask && !q.over {
		return asked{next: q.next}, err
	}
	var heard wiring.OIDCAnswer
	if q.ask {
		asking, cancel := context.WithTimeout(ctx, askFor)
		defer cancel()
		heard = q.ops.Ask(asking, q.key, q.claims, func(k wiring.OIDCKey) error { return s.keepKey(ctx, userID, &q, k) })
	}
	// The key has been used, so what came of it is written also at a shutdown.
	saving, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveFor)
	defer cancel()
	next, err := s.applyHeard(saving, userID, &q, &heard)
	return asked{next: next, changed: true, asked: q.ask, outcome: heard.Outcome, code: heard.Code, status: heard.Status}, err
}

// askedNow writes, before the key leaves, that it does.
func (s *Service) askedNow(ctx context.Context, userID int64) (q question, err error) {
	err = s.update(ctx, func(tx Tx) (err error) {
		if q, err = s.questionIn(ctx, tx, userID); err != nil || !q.ask {
			return err
		}
		q.rec.AskedAt, q.rec.Sent = s.now(), true
		return tx.SetProviderCheck(ctx, q.rec)
	})
	return q, err
}

// keepKey stores k, which the provider gave in place of q's, unless a sign-in
// has brought another meanwhile.
func (s *Service) keepKey(ctx context.Context, userID int64, q *question, k wiring.OIDCKey) error {
	saving, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveFor)
	defer cancel()
	err := s.update(saving, func(tx Tx) error {
		rec, _, err := tx.ProviderCheckByUserID(saving, userID)
		if err != nil {
			return err
		}
		if rec.Key != q.key {
			return refuse(ErrNotFound)
		}
		rec.Key, rec.KeyFrom, rec.KeyUntil, rec.Sent = k.Sealed, k.From, k.Until, false
		return tx.SetProviderCheck(saving, rec)
	})
	if err == nil {
		q.key = k.Sealed
	}
	return err
}

// applyHeard writes what a says, and what the clock ends, and answers when to
// look again.
func (s *Service) applyHeard(ctx context.Context, userID int64, q *question, a *wiring.OIDCAnswer) (next time.Time, err error) {
	err = s.changeFrom(ctx, source{}, func(tx Tx, j *journal) error {
		now := s.now()
		next = now.Add(askEvery)
		r, u, readErr := s.askableIn(ctx, tx, userID)
		if readErr != nil || u == nil {
			return readErr
		}
		rec, found, readErr := tx.ProviderCheckByUserID(ctx, userID)
		if readErr != nil || !found {
			return readErr
		}
		var no access.Away
		if q.ask && rec.Key == q.key && bytes.Equal(r.oidc.Binding, q.ops.Binding) { // else a sign-in, or another provider, came since
			if no, readErr = s.heardIn(ctx, tx, j, r, u, &rec, q, a); readErr != nil {
				return readErr
			}
		}
		st := standingOf(&rec, now, r.oidc.Ask != nil, r.OIDCAdmission.Claim != "")
		next = st.next
		if no != "" {
			st.why, st.sessionsOver, st.keysOver = no, true, true
		}
		return s.endStandingIn(ctx, tx, j, u, &rec, st)
	})
	return next, err
}

// heardIn puts a into rec, and answers why the provider no longer lets u in, empty
// while it does or says nothing of it. Before a key has worked once, a no says as
// much about the provider's settings as about u.
func (s *Service) heardIn(ctx context.Context, tx Tx, j *journal, r opRules, u *access.User, rec *ProviderCheck, q *question, a *wiring.OIDCAnswer) (no access.Away, err error) {
	now := s.now()
	switch a.Outcome {
	case wiring.OIDCGood:
		if r.OIDCAdmission.admit(a.Claims) != nil {
			no = access.AwayNotAdmitted
			break
		}
		rec.GoodAt, rec.SilentSince, rec.Sent, rec.Tried = now, time.Time{}, false, true
		if nameErr := s.renameLinkIn(ctx, tx, u, linkName(a.Claims)); nameErr != nil {
			return "", nameErr
		}
		return "", s.syncHeardIn(ctx, tx, j, r, u, a.Claims)
	case wiring.OIDCGone:
		no = access.AwayRefused
	case wiring.OIDCRefused:
		if q.first && now.Sub(rec.GoodAt) <= dayUnasked {
			no = access.AwayRefused
			break
		}
		rec.Key = "" // it may have run out, or been taken for a stolen one
		return "", nil
	case wiring.OIDCUnusable, wiring.OIDCNotSetUp:
		rec.Key = ""
		return "", nil
	default:
		if !a.Sent {
			rec.Sent = !q.first
		}
		if rec.SilentSince.IsZero() {
			rec.SilentSince = now
		}
		return "", nil
	}
	if !rec.Tried {
		rec.Key = ""
		return "", nil
	}
	return no, nil
}

// syncHeardIn gives u the rights claims map to, as a sign-in does.
func (s *Service) syncHeardIn(ctx context.Context, tx Tx, j *journal, r opRules, u *access.User, claims wiring.OIDCClaims) error {
	if !r.Provisioning.syncs(u) {
		return nil
	}
	synced, err := s.syncRightsTo(ctx, tx, u, s.orderRights(r.Provisioning.mapped(claims)), "")
	j.add(synced...)
	return err
}

// endStandingIn ends what st says is over. Of an account with a way in of its own
// that is the sign-ins from the provider and nothing else. A managed one loses
// every sign-in, and unless only its day ran out, its keys and invitations rest.
func (s *Service) endStandingIn(ctx context.Context, tx Tx, j *journal, u *access.User, rec *ProviderCheck, st standing) error {
	managed, err := managedIn(ctx, tx, u)
	if err != nil {
		return err
	}
	if managed && st.keysOver && st.why == "" {
		st.why = access.AwayUnreachable
	}
	if !st.sessionsOver && (!managed || !st.keysOver) {
		return tx.SetProviderCheck(ctx, *rec)
	}
	ended, err := endViaProvider(ctx, tx, u.ID, managed)
	if err != nil {
		return err
	}
	if st.why == "" {
		if len(ended) > 0 {
			j.unlogged = append(j.unlogged, Event{Kind: EventSessionsExpired, At: s.now(), UserID: u.ID, SessionIDs: ended})
		}
		return tx.SetProviderCheck(ctx, *rec)
	}
	j.addDetail(Event{Kind: EventProviderWithdrew, At: s.now(), UserID: u.ID, Method: access.MethodOIDC, SessionIDs: ended}, string(st.why))
	if managed {
		u.Away, u.UpdatedAt = st.why, s.now()
		if err := tx.UpdateUser(ctx, u); err != nil {
			return err
		}
	}
	return tx.DeleteProviderCheck(ctx, u.ID)
}

// endViaProvider deletes the sessions of userID that came through the provider,
// or all, and answers their IDs.
func endViaProvider(ctx context.Context, tx Tx, userID int64, all bool) ([]string, error) {
	if all {
		ended, err := tx.DeleteUserSessions(ctx, userID, "")
		slices.Sort(ended)
		return ended, err
	}
	sessions, err := tx.SessionsByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	var ended []string
	for i := range sessions {
		if !sessions[i].ViaProvider {
			continue
		}
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: sessions[i].ID, UserID: userID}); err != nil {
			return nil, err
		}
		ended = append(ended, sessions[i].ID)
	}
	slices.Sort(ended)
	return ended, nil
}
