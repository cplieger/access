package account

import (
	"context"
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/admincode"
	"github.com/cplieger/access/internal/wiring"
)

// OIDCStartRecover begins a single sign-on account's recovery from c with
// code, a link code: a flow carrying the code's digest, its cookie set on w,
// and the provider's authorization URL. Its refusals, in order: beginOver's,
// a *MalformedError for no code, OIDCStart's admission and request charge,
// access.ErrTokenInvalid for a miss, an expired or spent code or a sign-in
// code (past c's IP key's misses, Limiter.AdminCodeMiss's refusal), then
// the provider begin's. It never spends the code; lockRecovery says when
// the callback does.
func (s *Service) OIDCStartRecover(c Client, w http.ResponseWriter, r *http.Request, code access.Secret) (string, error) { //nolint:gocritic // hugeParam: the request's Client, read once
	rules, err := s.beginOver(c.Secure)
	if err != nil {
		return "", err
	}
	digest, ok := admincode.Parse(code.Reveal())
	if !ok {
		return "", &MalformedError{Field: fieldCode}
	}
	set, err := s.chargeOIDC(&rules, c)
	if err != nil {
		return "", err
	}
	if hit := s.codes.find(digest, s.now()); hit == nil || !hit.link {
		return "", s.codeMiss(c)
	}
	return set.Begin(w, r, s.authn.Cookie(), wiring.OIDCBegin{Intent: wiring.OIDCRecover, CodeDigest: digest[:]})
}

// recovery is one recovery callback: the link code its flow sealed, the
// flow and the claims the provider proved for it, and what its write's last
// run decided.
type recovery struct {
	flow        *wiring.OIDCFlow
	claims      *wiring.OIDCClaims
	syncTo      access.Role
	code        adminCode
	multiFactor bool
}

// recoverByCode is the recovery callback of flow under r: the early checks
// on claims (recoverEarly), which spare the code; then, under the code's
// per-user lock while the table holds it (lockRecovery, which settles the
// code), one Update that decides (recoverUserIn, recoverPend), links the
// identity and signs the account in by single sign-on, its events
// delivered once the lock is released. A code gone from the table is
// access.ErrTokenInvalid.
func (s *Service) recoverByCode(ctx context.Context, box *outbox, r opRules, c Client, flow *wiring.OIDCFlow, claims *wiring.OIDCClaims, admitted bool) (oidcResult, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and the callback's Client
	if err := s.recoverEarly(ctx, box, &r, c, claims, admitted); err != nil {
		return oidcResult{}, err
	}
	var digest admincode.Digest
	copy(digest[:], flow.CodeDigest)
	hit := s.codes.find(digest, s.now())
	if hit == nil || !hit.link {
		return oidcResult{}, access.ErrTokenInvalid
	}
	rec := &recovery{code: *hit, flow: flow, claims: claims}
	in, err := s.createSession(ctx, box, r, c, &sessionOp{
		method:   access.MethodOIDC,
		authTime: claims.AuthTime,
		serial:   func(ctx context.Context) (func(bool, error), error) { return s.lockRecovery(ctx, &rec.code) },
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			return s.recoverUserIn(ctx, tx, r, rec)
		},
		pend: func(ctx context.Context, tx Tx, j *journal, u *access.User) (*pending, error, error) {
			return s.recoverPend(ctx, tx, j, u, r.oidc.Binding, rec)
		},
		bind: func(ctx context.Context, tx Tx, j *journal, u *access.User, _ *access.Session) error {
			return s.recoverLinkIn(ctx, tx, j, u, rec)
		},
		fill: func(sess *access.Session) { sess.MultiFactor = rec.multiFactor },
	})
	if k := kindRefused(err); k != nil {
		return oidcResult{}, k.err
	}
	if err != nil {
		return oidcResult{}, err
	}
	return oidcResult{out: OIDCOutcome{Kind: OutcomeSignedIn, SignedIn: in}}, nil
}

// recoverEarly is a recovery's checks before its write, on claims under r,
// each made again in that write: the proof fresh (ErrConfirmRequired), the
// identity admitted (refuseIdentity: ErrNotAdmitted, journalled), with the
// evidence RequireSecondFactor asks for (ErrOIDCAssurance), and linked to no
// account (ErrOIDCIdentityTaken).
func (s *Service) recoverEarly(ctx context.Context, box *outbox, r *opRules, c Client, claims *wiring.OIDCClaims, admitted bool) error { //nolint:gocritic // hugeParam: the callback's Client
	switch {
	case !recentProof(claims.AuthTime, s.now(), r.RecentAuth):
		return ErrConfirmRequired
	case !admitted:
		return s.refuseIdentity(ctx, box, c, claims.Identity)
	}
	if err := r.assured(*claims); err != nil {
		return err
	}
	_, linked, err := userByOIDC(ctx, s.store, claims.Identity)
	switch {
	case err != nil:
		return storeErr(err)
	case linked:
		return ErrOIDCIdentityTaken
	}
	return nil
}

// recentProof reports whether a provider sign-in at at lies in
// [now - recentAuth, now] (OpenID Connect Core 1.0 §2), so a clock stepped
// back behind it refuses it; the zero time of a provider that stated none
// is before every window.
func recentProof(at, now time.Time, recentAuth time.Duration) bool {
	return !at.Before(now.Add(-recentAuth)) && !at.After(now)
}

// lockRecovery is a recovery's hold on its code c (lockHeld), whose release
// spends c once the recovery's write returned its user, which may have
// committed (storage rule 10), or answered a kindError, and then
// releases the lock.
func (s *Service) lockRecovery(ctx context.Context, c *adminCode) (release func(completed bool, answer error), err error) {
	unlock, err := s.lockHeld(ctx, c)
	if err != nil {
		return nil, err
	}
	return func(completed bool, answer error) {
		if completed || kindRefused(answer) != nil {
			s.codes.spend(c.user, c.digest)
		}
		unlock()
	}, nil
}

// recoverUserIn is the head of a recovery's Update: the code's user read
// in tx and answerIn's test of its link code on the account as unlinked,
// whose refusal it answers, writing nothing; a link made during the flow
// is recoverPend's, in its order.
func (s *Service) recoverUserIn(ctx context.Context, tx Tx, r opRules, rec *recovery) (*access.User, error) { //nolint:gocritic // hugeParam: the operation's one Rules value
	rec.multiFactor, rec.syncTo = false, ""
	u, found, err := tx.UserByID(ctx, rec.code.user)
	switch {
	case err != nil:
		return nil, err
	case !found:
		return nil, refuse(access.ErrTokenInvalid)
	}
	if _, err := s.answerIn(ctx, tx, r, &rec.code, codeUse{user: unlinked(u)}); err != nil {
		return nil, err
	}
	return u, nil
}

// unlinked is a copy of u with no single sign-on identity.
func unlinked(u *access.User) *access.User {
	v := u.Clone()
	v.OIDC = access.OIDCIdentity{}
	return v
}

// recoverPend decides, after recoverUserIn, whether rec's link of its proved
// identity to u goes on, under the Rules commitRules loads for binding at
// the write, and sets rec's multiFactor and syncTo under them.
// Its ErrAlreadyLinked, a kindError for a link made during the flow, comes
// after the flow's own refusals (deadline, freshness, admission,
// assurance), so such a link deletes the code only once the write's
// proof checks pass; ErrOIDCIdentityTaken comes last.
func (s *Service) recoverPend(ctx context.Context, tx Tx, j *journal, u *access.User, binding []byte, rec *recovery) (entry *pending, refused, err error) {
	rules, err := s.commitRules(binding)
	if err != nil {
		return nil, err, nil
	}
	claims := *rec.claims
	switch {
	case !rec.flow.Deadline.After(s.now()):
		return nil, access.ErrOIDCStateLost, nil
	case !recentProof(claims.AuthTime, s.now(), rules.RecentAuth):
		return nil, ErrConfirmRequired, nil
	case rules.OIDCAdmission.admit(claims) != nil:
		return nil, ErrNotAdmitted, s.refuseIdentityIn(ctx, tx, j, claims.Identity)
	}
	if assuranceErr := rules.assured(claims); assuranceErr != nil {
		return nil, assuranceErr, nil
	}
	if !u.OIDC.IsZero() {
		return nil, nil, refuse(&kindError{err: ErrAlreadyLinked})
	}
	rec.multiFactor = rules.proves(claims)
	if rules.Provisioning.SyncRole {
		rec.syncTo = rules.Provisioning.role(claims)
	}
	_, taken, err := userByOIDC(ctx, tx, claims.Identity)
	switch {
	case err != nil:
		return nil, nil, err
	case taken:
		return nil, ErrOIDCIdentityTaken, nil
	}
	return nil, nil, nil
}

// recoverLinkIn is a recovery's write for u: the link to rec's identity,
// EventOIDCLinked, EventAdminCodeRedeemed with the code's answer, then u's
// role synced to rec.syncTo unless it is empty. The account's local methods
// stay as the code's issue left them, dormant.
func (s *Service) recoverLinkIn(ctx context.Context, tx Tx, j *journal, u *access.User, rec *recovery) error {
	u.OIDC, u.UpdatedAt = rec.claims.Identity, s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	j.add(Event{Kind: EventOIDCLinked, At: s.now(), UserID: u.ID})
	j.addDetail(Event{Kind: EventAdminCodeRedeemed, At: s.now(), UserID: u.ID}, string(rec.code.lost))
	if rec.syncTo == "" {
		return nil
	}
	synced, err := s.syncRoleTo(ctx, tx, u, rec.syncTo, "")
	if synced != nil {
		j.add(*synced)
	}
	return err
}
