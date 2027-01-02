package account

import (
	"bytes"
	"context"
	"errors"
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
	// weekUnsaid is how long somebody stays signed in about whom the provider says
	// nothing: it is away, it cannot be asked, or its yes is not about this app (the
	// standard's rule 2.5). Their API keys go on for as long.
	weekUnsaid = 7 * 24 * time.Hour
	// lately is how old a yes is at most that a refused key says something against,
	// and how long ago somebody used the app whom an admin hears about.
	lately = 24 * time.Hour
	// nameless is how long the provider states no name of somebody before that
	// means that they have gone: one that asks a directory states none while the
	// directory is down.
	nameless = time.Hour
	// longGap is after how long without a question a silence from before it says
	// nothing any more: the provider may have been back all the time.
	longGap = 3 * 24 * time.Hour
	// saveTries is how often what a provider said is saved before it is given up.
	saveTries = 3
)

// standing is what a ProviderCheck says at one moment.
type standing struct {
	next         time.Time   // when to look again
	why          access.Away // of sessionsOver, empty for a week that ran out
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
		sessions = p.GoodAt.Add(weekUnsaid)
	case !usable:
		sessions, keys = p.GoodAt.Add(weekUnsaid), laterOf(p.GoodAt, p.SilentSince).Add(weekUnsaid)
	default:
		if !p.SilentSince.IsZero() {
			sessions, keys, st.why = p.SilentSince.Add(weekUnsaid), p.SilentSince.Add(weekUnsaid), access.AwayUnreachable
		}
		at := p.nextQuestion(now)
		st.ask = !now.Before(at)
		st.next = earlierOf(st.next, at)
	}
	if week := p.SignedInAt.Add(weekUnsaid); !groupRule && (sessions.IsZero() || week.Before(sessions)) {
		sessions, st.why = week, ""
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
// it gave one before, as Google does. A link that waited for its person's yes has
// its key in hold. What rested while u was away works again.
func (s *Service) seenIn(ctx context.Context, tx Tx, u *access.User, key wiring.OIDCKey) error {
	rec, _, err := tx.ProviderCheckByUserID(ctx, u.ID)
	if err != nil {
		return err
	}
	now := s.now()
	if key.Sealed == "" && rec.Key == "" {
		key = s.asks.heldOf(u.OIDC, now)
	}
	rec.UserID, rec.SignedInAt, rec.GoodAt = u.ID, now, now
	rec.AskedAt, rec.SilentSince, rec.NamelessSince = time.Time{}, time.Time{}, time.Time{}
	if key.Sealed != "" {
		rec.Key, rec.KeyFrom, rec.KeyUntil, rec.Sent, rec.Tried = key.Sealed, key.From, key.Until, false, false
	}
	if err := tx.SetProviderCheck(ctx, rec); err != nil || u.Away == "" {
		return err
	}
	u.Away = ""
	return tx.UpdateUser(ctx, u)
}

// asksWith reports whether the app asks its provider about people, one of whom has
// rec. A provider that could not be reached at the app's start (oidc.Method(nil))
// tells nothing of that, and a key, or a question that was answered once, says that
// it did.
func (r *opRules) asksWith(rec *ProviderCheck) bool {
	if r.oidcOff != nil {
		return wiring.OIDCWired(r.OIDC) && (rec.Key != "" || rec.Tried)
	}
	return r.oidc.Ask != nil
}

// restsIn reports whether the keys and invitations of u rest, since the provider,
// the only way in they have, lets them in no more. An account that got one of its
// own since, and an app that has taken its provider out or asks it nothing any more,
// look at none of it. Whoever was taken off the provider meanwhile (unlink) is away until
// they have signed in by another way, whatever ways they have and whatever the app asks.
func restsIn(ctx context.Context, tx Tx, r *opRules, u *access.User) (bool, error) {
	switch {
	case u.Away == "" || isOwner(u):
		return false, nil
	case u.OIDC.IsZero():
		return true, nil
	case !wiring.OIDCWired(r.OIDC) || r.oidcOff == nil && r.oidc.Ask == nil:
		return false, nil
	}
	return providerAloneIn(ctx, tx, r, u)
}

// question is what the save before it found: whether the provider is to be asked
// about a person, and with what.
type question struct {
	next   time.Time // when to look again, where there is nothing to do
	ops    wiring.OIDCOps
	key    string // the one it went out with, then the one that came back
	claims []string
	rec    ProviderCheck
	last   time.Time // the question before
	first  bool      // key had never left before
	ask    bool
	over   bool // something has ended by the clock
	note   bool // there is nothing to ask with, which rec has to say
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
	if err != nil {
		return q, err
	}
	if !found { // of a store from before, or linked by the app's own code: their time begins now
		rec = ProviderCheck{UserID: userID, SignedInAt: now, GoodAt: now}
	}
	st := standingOf(&rec, now, r.asksWith(&rec), r.OIDCAdmission.Claim != "")
	q.next, q.ask, q.over, q.note = st.next, st.ask, st.sessionsOver || st.keysOver, rec.Key == "" || !found
	q.ops, q.claims, q.key, q.first, q.last, q.rec = r.oidc, pendingClaimNames(&r.Rules), rec.Key, !rec.Sent, rec.AskedAt, rec
	return q, nil
}

// askableIn is userID, with the Rules, when something hangs on the provider's
// word about them, else nil.
func (s *Service) askableIn(ctx context.Context, tx Tx, userID int64) (opRules, *access.User, error) {
	r, err := s.loadRulesIn(ctx, tx)
	if err != nil || !wiring.OIDCWired(r.OIDC) {
		return r, nil, err
	}
	u, found, err := tx.UserByID(ctx, userID)
	if err != nil || !found || !u.Enabled || isOwner(u) || u.OIDC.IsZero() || u.Away != "" {
		return r, nil, err
	}
	alone, err := providerAloneIn(ctx, tx, &r, u)
	if err != nil || alone {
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
	ctx, cancel := context.WithTimeout(ctx, askFor)
	defer cancel()
	q, err := read(ctx, s, func(tx Tx) (question, error) { return s.questionIn(ctx, tx, userID) })
	switch {
	case err != nil:
		return asked{}, err
	case !q.ask && !q.over && q.note:
		return asked{next: q.next}, s.saveNote(ctx, userID)
	case !q.ask && !q.over:
		return asked{next: q.next}, nil
	}
	var heard wiring.OIDCAnswer
	if q.ask {
		if heard, err = s.hearAbout(ctx, userID, &q); err != nil {
			return asked{}, err
		}
	}
	var next time.Time
	err = saveAgain(ctx, func(ctx context.Context) (err error) {
		next, err = s.applyHeard(ctx, userID, &q, &heard)
		return err
	})
	return asked{next: next, changed: true, asked: q.ask, outcome: heard.Outcome, code: heard.Code, status: heard.Status}, err
}

// saveNote writes that userID uses the app and nobody can ask about them.
func (s *Service) saveNote(ctx context.Context, userID int64) error {
	return s.update(ctx, func(tx Tx) error {
		q, err := s.questionIn(ctx, tx, userID)
		if err != nil || !q.note {
			return err
		}
		q.rec.AskedAt = s.now()
		return tx.SetProviderCheck(ctx, q.rec)
	})
}

// hearAbout asks the provider about userID with q, which it reads again in the
// write that says that the key leaves. Without a provider since the app's start, and
// while one is away and another question tries it, nothing is sent and no answer
// comes.
func (s *Service) hearAbout(ctx context.Context, userID int64, q *question) (wiring.OIDCAnswer, error) {
	if q.ops.Ask == nil {
		return wiring.OIDCAnswer{}, nil
	}
	release, ok := s.asks.slot(ctx)
	if !ok {
		return wiring.OIDCAnswer{}, nil
	}
	defer release()
	err := s.update(ctx, func(tx Tx) (err error) {
		if *q, err = s.questionIn(ctx, tx, userID); err != nil || !q.ask {
			return err
		}
		q.rec.AskedAt, q.rec.Sent = s.now(), true
		return tx.SetProviderCheck(ctx, q.rec)
	})
	if err != nil || !q.ask || q.ops.Ask == nil {
		return wiring.OIDCAnswer{}, err
	}
	return q.ops.Ask(ctx, q.key, q.claims, func(k wiring.OIDCKey) error { return s.keepKey(ctx, userID, q, k) }), nil
}

// keepKey stores k, which the provider gave in place of q's, unless a sign-in
// came meanwhile.
func (s *Service) keepKey(ctx context.Context, userID int64, q *question, k wiring.OIDCKey) error {
	err := saveAgain(ctx, func(ctx context.Context) error {
		return s.update(ctx, func(tx Tx) error {
			rec, _, err := tx.ProviderCheckByUserID(ctx, userID)
			if err != nil {
				return err
			}
			if !q.about(&rec) {
				return refuse(ErrNotFound)
			}
			rec.Key, rec.KeyFrom, rec.KeyUntil, rec.Sent = k.Sealed, k.From, k.Until, k.Leaves
			return tx.SetProviderCheck(ctx, rec)
		})
	})
	if err == nil {
		q.key = k.Sealed
	}
	return err
}

// about reports whether rec is still the one that q was asked for: a sign-in since
// may have kept the key, where the provider gave no other.
func (q *question) about(rec *ProviderCheck) bool {
	return rec.Key == q.key && rec.SignedInAt.Equal(q.rec.SignedInAt)
}

// saveAgain runs save, and again after an error of the store: the key has been used,
// so what came of it is written also at a shutdown, and asked for no second time.
func saveAgain(ctx context.Context, save func(context.Context) error) error {
	saving, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveFor)
	defer cancel()
	for try := 1; ; try++ {
		err := save(saving)
		if err == nil || errors.Is(err, ErrNotFound) || try == saveTries || saving.Err() != nil {
			return err
		}
		time.Sleep(time.Second)
	}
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
		if q.ask && q.about(&rec) && (r.oidc.Ask == nil) == (q.ops.Ask == nil) && bytes.Equal(r.oidc.Binding, q.ops.Binding) && slices.Equal(pendingClaimNames(&r.Rules), q.claims) {
			if no, readErr = s.heardIn(ctx, tx, j, r, u, &rec, q, a); readErr != nil {
				return readErr
			}
		}
		st := standingOf(&rec, now, r.asksWith(&rec), r.OIDCAdmission.Claim != "")
		next = st.next
		if no != "" {
			st.why, st.sessionsOver, st.keysOver = no, true, true
		}
		return s.endStandingIn(ctx, tx, j, &r, u, &rec, st)
	})
	return next, err
}

// heardIn puts a into rec, and answers why the provider no longer lets u in, empty
// while it does or says nothing of it. Before a key has worked once, a no says as
// much about the provider's settings as about u.
func (s *Service) heardIn(ctx context.Context, tx Tx, j *journal, r opRules, u *access.User, rec *ProviderCheck, q *question, a *wiring.OIDCAnswer) (no access.Away, err error) {
	now := s.now()
	named := rec.NamelessSince
	rec.NamelessSince = time.Time{}
	switch a.Outcome {
	case wiring.OIDCGood:
		if r.OIDCAdmission.admit(a.Claims) != nil {
			return rec.no(access.AwayNotAdmitted), nil
		}
		rec.GoodAt, rec.SilentSince, rec.Sent, rec.Tried = now, time.Time{}, false, true
		if nameErr := s.renameLinkIn(ctx, tx, u, linkName(a.Claims)); nameErr != nil {
			return "", nameErr
		}
		return "", s.syncHeardIn(ctx, tx, j, r, u, a.Claims)
	case wiring.OIDCDenied:
		return rec.no(access.AwayRefused), nil
	case wiring.OIDCGone:
		rec.Sent, rec.SilentSince = false, time.Time{}
		if named.IsZero() {
			named = now
		}
		if now.Sub(named) >= nameless {
			return rec.no(access.AwayRefused), nil
		}
		rec.NamelessSince = named
	case wiring.OIDCRefused:
		if q.first && now.Sub(rec.GoodAt) <= lately {
			return rec.no(access.AwayRefused), nil
		}
		rec.Key = "" // it may have run out, or been taken for a stolen one
	case wiring.OIDCUnusable, wiring.OIDCNotSetUp:
		rec.Key = ""
	default:
		rec.unanswered(now, q, a.Sent)
	}
	return "", nil
}

// no is why the provider lets p's user in no more. Before a key has worked once, that
// says as much about the settings there as about them, and only the key goes.
func (p *ProviderCheck) no(why access.Away) access.Away {
	if p.Tried {
		return why
	}
	p.Key = ""
	return ""
}

// unanswered notes that no answer came to q at now, sent if its key left.
func (p *ProviderCheck) unanswered(now time.Time, q *question, sent bool) {
	if !q.last.IsZero() && now.Sub(q.last) > longGap || p.SilentSince.IsZero() {
		p.SilentSince = now
	}
	if !sent {
		p.AskedAt, p.Sent = now, !q.first
	}
}

// syncHeardIn gives u the rights claims map to, as a sign-in does.
func (s *Service) syncHeardIn(ctx context.Context, tx Tx, j *journal, r opRules, u *access.User, claims wiring.OIDCClaims) error {
	if !r.Provisioning.syncs(u) {
		return nil
	}
	synced, err := s.syncRightsTo(ctx, tx, u, s.orderPeoplesRights(r.Provisioning.mapped(claims)), "")
	j.add(synced...)
	return err
}

// endStandingIn ends what st says is over. Of an account with a way in of its own
// that is the sign-ins from the provider and nothing else. A managed one loses
// every sign-in, and unless only its day ran out, its keys and invitations rest.
func (s *Service) endStandingIn(ctx context.Context, tx Tx, j *journal, r *opRules, u *access.User, rec *ProviderCheck, st standing) error {
	alone, err := providerAloneIn(ctx, tx, r, u)
	if err != nil {
		return err
	}
	if alone && st.keysOver && st.why == "" {
		st.why = access.AwayUnreachable
	}
	if !st.sessionsOver && (!alone || !st.keysOver) {
		return tx.SetProviderCheck(ctx, *rec)
	}
	ended, err := endViaProvider(ctx, tx, u.ID, alone)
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
	// Of an account with a way in of its own too, which looks at it once that goes.
	u.Away, u.UpdatedAt = st.why, s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	rec.Key, rec.KeyFrom, rec.KeyUntil = "", time.Time{}, time.Time{}
	rec.SilentSince, rec.NamelessSince = time.Time{}, time.Time{}
	return tx.SetProviderCheck(ctx, *rec)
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
