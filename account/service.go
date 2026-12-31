package account

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/internal/nilcheck"
	"github.com/cplieger/access/internal/rightlist"
	"github.com/cplieger/access/internal/sessionrule"
	"github.com/cplieger/access/internal/signinproof"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/keylock"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/core/slogx"
	"github.com/cplieger/go/core/urlform"
)

// Service runs the account operations over one Store. Build it with New and
// stop it with Shutdown.
type Service struct {
	store   Store
	policy  Policy
	authn   *access.Authenticator
	hashes  hashShares
	limiter *ratelimit.Limiter
	// pendingSealer is Config.PendingSealer, or the ephemeral sealer New
	// made for a nil one.
	pendingSealer *sealed.Sealer
	rulesFn       func(context.Context, Tx) (Rules, error)
	onEvent       func(Event)
	breach        *http.Client
	log           *slog.Logger
	clock         func() time.Time
	pending       *pendingCache
	shown         *shownSecrets
	logins        loginCeremonies
	ready         *readiness // each sign-in method's last observed readiness
	// names orders the verifiers of one account's temporary password: at
	// most one holds the account's lock, keyed by its failure-record name
	// (the user's ID, or a typed name no user holds), from admission
	// through its success Update.
	names  *keylock.Set[string]
	guests guests
	puzzle bool // Config.Puzzle
	proofs *signinproof.Maker
	// steps orders the steps of one pending sign-in: a step holds its
	// ticket's lock from its read of the ticket until its answer is settled
	// in the cache.
	steps *keylock.Set[string]
	// allowance bounds the untrusted counted attempts between two
	// failure-record prunes.
	allowance *allowance
	// unverifiable holds the unverifiableKey of every ERROR
	// reportUnverifiable logged.
	unverifiable sync.Map
	asks         *askers
	cancel       context.CancelFunc
	done         chan struct{} // closed once the sweep and the last question have ended
	hooks        testHooks
	// failureKey is Config.FailureKey, masked; it is revealed only to build
	// each failure-record HMAC, so no field holds the key or a keyed HMAC.
	failureKey masked.Secret
	rights     []Right
	totp       TOTPConfig
	// totpUnwired is a zero Config.TOTP: totp is Away then, and no rule counts on it.
	totpUnwired bool
	firstOwner  FirstOwner
	// applied is the session policy the store records, as the last
	// committed apply wrote or read it.
	applied atomic.Pointer[SessionPolicy]
	// held is the configured policy whose second-factor rule the last
	// apply held off for an owner's missing break-glass path.
	held        atomic.Pointer[SessionPolicy]
	limited     *slogx.Limited // the lines that would come with every request
	links       mailShare
	digits      digitsOnTheWay
	notes       mailShare
	inviteMails inviteMails
	linkMails   inviteMails   // by user, of a link an admin caused
	mailer      Mailer        // Config.Mailer; nil sends nothing
	asked       chan struct{} // a place for each name ForgotPassword looks up
	interval    time.Duration
	logMaxAge   time.Duration
	logChanges  int
	logSessions int
	// applying serializes the applies of the session policy.
	applying sync.Mutex
	closed   atomic.Bool
	setUp    atomic.Bool // a user was enabled once
	// singleUser is Config.Policy.SingleUser() as New read it; no later
	// answer of the Policy changes a rule.
	singleUser bool
}

// testHooks are set only from export_test.go; every nil hook is skipped.
type testHooks struct {
	// wrapHasher wraps Config.Hasher, to count or stall its reservations.
	wrapHasher func(hashing) hashing
	// betweenSessionCalls runs on the sweep goroutine after a full
	// CleanupExpiredSessions call's events are dispatched, before the next.
	betweenSessionCalls func(ctx context.Context)
	// failureSweep runs before every failure-record leg, New's included.
	failureSweep func(ctx context.Context)
	// admitted runs once a counted attempt holds its permit and slot, before
	// its context check.
	admitted func(ctx context.Context)
	// beforeVerify runs after the count Update committed, before Verify.
	beforeVerify func(ctx context.Context)
	// afterVerify runs once Verify returned true, before the rehash.
	afterVerify func(ctx context.Context)
	// nameLockWait runs before a verifier waits on the account lock key.
	nameLockWait func(ctx context.Context, key string)
	// codeCounted runs once a code's count Update returned, whether it
	// stored a count or not, before its success Update.
	codeCounted func(ctx context.Context)
	// stepLockWait runs before a step waits on its ticket's lock.
	stepLockWait func(ctx context.Context)
}

// New refuses a nil collaborator, a FailureKey that is not 32 bytes, a
// half-set TOTP, a PendingSealer that cannot seal for ten minutes, a list
// of rights completeRights refuses, a negative CleanupInterval, MaxPending or
// Log* field, a Rules value checkRules refuses, each naming its field, and a
// store that is set up and has no owner (ErrNoOwner). It trims the security log,
// sweeps the failure records and applies the session policy, returning any one's
// error, then sweeps until Shutdown.
func New(ctx context.Context, cfg Config) (*Service, error) {
	return newService(ctx, cfg, testHooks{})
}

func newService(ctx context.Context, cfg Config, hooks testHooks) (*Service, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	rights, err := completeRights(cfg.Rights, cfg.Policy.SingleUser())
	if err != nil {
		return nil, err
	}
	s := &Service{
		limited:       newLimited(),
		store:         cfg.Store,
		policy:        cfg.Policy,
		authn:         cfg.Authenticator,
		hashes:        hashShares{hasherOf{cfg.Hasher}},
		limiter:       cfg.Limiter,
		pendingSealer: cfg.PendingSealer,
		rulesFn:       cfg.Rules,
		onEvent:       cfg.OnEvent,
		mailer:        cfg.Mailer,
		asked:         make(chan struct{}, askedAtOnce),
		links:         mailShare{pause: linkPause, window: 24 * time.Hour, most: linksADay},
		digits:        digitsOnTheWay{share: mailShare{pause: digitsPause, window: 24 * time.Hour, most: digitsADay}},
		notes:         mailShare{window: time.Hour, most: notesAnHour + 1},
		inviteMails:   inviteMails{share: mailShare{window: time.Hour, most: invitesAnHour}},
		breach:        cfg.Breach,
		log:           cfg.Logger,
		clock:         cfg.Now,
		hooks:         hooks,
		rights:        rights,
		failureKey:    masked.NewSecret(string(cfg.FailureKey)),
		interval:      cfg.CleanupInterval,
		logMaxAge:     cmp.Or(cfg.LogMaxAge, DefaultLogMaxAge),
		logChanges:    cmp.Or(cfg.LogMaxChanges, DefaultLogMaxChanges),
		logSessions:   cmp.Or(cfg.LogMaxSessions, DefaultLogMaxSessions),
		done:          make(chan struct{}),
		asks:          newAskers(),
		allowance:     newAllowance(),
		names:         keylock.New(strings.Compare),
		steps:         keylock.New(strings.Compare),
		singleUser:    cfg.Policy.SingleUser(),
		totp:          cfg.TOTP,
		firstOwner:    cfg.FirstOwner,
		puzzle:        cfg.Puzzle,
	}
	s.proofs = signinproof.New(s.now)
	if s.totpUnwired = s.totp == (TOTPConfig{}); s.totpUnwired {
		s.totp.Away = true
	}
	if s.totp.Away {
		s.totp.Sealer = sealed.NewEphemeral() // it opens none of the records
	}
	if hooks.wrapHasher != nil {
		s.hashes.h = hooks.wrapHasher(s.hashes.h)
	}
	if s.interval == 0 {
		s.interval = defaultCleanupInterval
	}
	if s.pendingSealer == nil {
		s.pendingSealer = sealed.NewEphemeral()
	}
	maxPending := cfg.MaxPending
	if maxPending == 0 {
		maxPending = defaultMaxPending
	}
	s.pending = newPendingCache(maxPending)
	s.shown = newShownSecrets()
	rules, err := s.checkedRules(ctx, nil)
	if err != nil {
		return nil, err
	}
	// A refused store stays as it is, so the checks come before every write.
	if err := cmp.Or(s.checkOwner(ctx), s.checkStoredMode(ctx, rules)); err != nil {
		return nil, err
	}
	if err := s.drainLog(ctx); err != nil {
		return nil, err
	}
	if err := s.sweepFailures(ctx); err != nil {
		return nil, err
	}
	s.ready = &readiness{}
	if _, err := s.ready.observe(s.now, func() ([]MethodReady, error) {
		return s.methodStates(operationRules(rules.withDefaults())), nil
	}); err != nil {
		return nil, err
	}
	op := operationRules(rules.withDefaults())
	s.logNoPath(op)
	s.logRetiredRights(op)
	if _, err := s.applyPolicy(ctx, true); err != nil {
		return nil, err
	}
	sessionrule.Install(s.authn, s.verifyPolicy, s.appliedRule)
	sessionrule.OldCookie(s.authn, s.endOldCookie)
	sessionrule.Still(s.authn, s.stillThere)
	rightlist.Set(s.authn, s.everyRight())
	sweepCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.cancel = cancel
	var loops sync.WaitGroup
	loops.Go(func() { s.run(sweepCtx) })
	loops.Go(func() { s.runQuestions(sweepCtx) })
	go func() {
		loops.Wait()
		close(s.done)
	}()
	return s, nil
}

func validateConfig(cfg Config) error {
	for _, f := range []struct {
		v    any
		name string
	}{
		{cfg.Store, "Store"},
		{cfg.Policy, "Policy"},
		{cfg.Authenticator, "Authenticator"},
		{cfg.Hasher, "Hasher"},
		{cfg.Limiter, "Limiter"},
		{cfg.Rules, "Rules"},
	} {
		if nilcheck.Is(f.v) {
			return fmt.Errorf("account: Config.%s is nil", f.name)
		}
	}
	if len(cfg.FailureKey) != failureKeySize {
		return fmt.Errorf("account: Config.FailureKey is %d bytes, want %d", len(cfg.FailureKey), failureKeySize)
	}
	if err := cmp.Or(cfg.TOTP.validate(), checkFirstOwner(cfg.FirstOwner)); err != nil {
		return err
	}
	if cfg.PendingSealer != nil {
		if _, err := cfg.PendingSealer.Seal(pendingLinkPurpose, nil, pendingLinkLifetime); err != nil {
			return fmt.Errorf("account: Config.PendingSealer cannot seal for %s; leave it nil for an ephemeral sealer: %w", pendingLinkLifetime, err)
		}
	}
	if cfg.CleanupInterval < 0 {
		return fmt.Errorf("account: Config.CleanupInterval must not be negative, got %s", cfg.CleanupInterval)
	}
	if cfg.MaxPending < 0 {
		return fmt.Errorf("account: Config.MaxPending must not be negative, got %d", cfg.MaxPending)
	}
	if cfg.LogMaxAge < 0 {
		return fmt.Errorf("account: Config.LogMaxAge must not be negative, got %s", cfg.LogMaxAge)
	}
	for _, f := range []struct {
		name string
		v    int
	}{{"LogMaxChanges", cfg.LogMaxChanges}, {"LogMaxSessions", cfg.LogMaxSessions}} {
		if f.v < 0 {
			return fmt.Errorf("account: Config.%s must not be negative, got %d", f.name, f.v)
		}
	}
	return nil
}

// Shutdown stops the sweep and waits for a sweep and the questions to the single
// sign-on provider in progress, or returns
// ctx's error when ctx ends first; the sweep then still dispatches the
// events of a cleanup call that returned and stops before the next. Every
// operation called after Shutdown begins returns ErrServiceClosed. A second
// Shutdown waits the same way.
func (s *Service) Shutdown(ctx context.Context) error {
	s.closed.Store(true)
	s.cancel()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Authenticator returns Config.Authenticator.
func (s *Service) Authenticator() *access.Authenticator { return s.authn }

// Origins answers the origins an unsafe request may name in its Origin
// header when it sends no Sec-Fetch-Site: Rules.HTTPSOrigin and
// Rules.Origins as Config.Rules returns them now, none while they are
// invalid. Give it to gate.Config.Origins so the app's rows admit what the
// auth routes admit.
func (s *Service) Origins() []urlform.Origin {
	r, err := s.loadRules()
	if err != nil {
		return nil
	}
	var out []urlform.Origin
	for _, raw := range append([]string{r.HTTPSOrigin}, r.Origins...) {
		// An unset HTTPSOrigin is "", which ParseOrigin refuses.
		if o, err := urlform.ParseOrigin(raw); err == nil {
			out = append(out, o)
		}
	}
	return out
}

// RequireRecentAuth is access.RequireRecentAuth with the current
// Rules().RecentAuth and Config.Now; accesshttp's recent_auth guard calls it.
// An invalid Rules() value is ErrRulesInvalid.
func (s *Service) RequireRecentAuth(p access.Principal) error {
	r, err := s.begin()
	if err != nil {
		return err
	}
	return s.recentAuth(r, p)
}

func (s *Service) recentAuth(r opRules, p access.Principal) error {
	return access.RequireRecentAuth(p, r.RecentAuth, s.now())
}

// RequireRecentFullAuth is access.RequireRecentFullAuth with the current
// Rules().RecentAuth and Config.Now, for an app's own change to how anyone
// signs in, who the app believes a client is, or where a secret goes. An
// invalid Rules() value is ErrRulesInvalid.
func (s *Service) RequireRecentFullAuth(p access.Principal) error {
	r, err := s.begin()
	if err != nil {
		return err
	}
	return s.recentFullAuth(r, p)
}

func (s *Service) recentFullAuth(r opRules, p access.Principal) error {
	return access.RequireRecentFullAuth(p, r.RecentAuth, s.now())
}

// RequireKeyRight admits p to an operation that right opens to keys beside
// every session: nil for a session, whose user's rights the operation's Policy
// asks, or for a built-in API-key principal (access.Principal.IsAPIKey) that
// has right. A bypass or custom verifier's principal is ErrSessionRequired,
// and a key without right a *RightError. It reads the request's principal
// only: the operation it guards re-reads a key's authority inside its
// transaction.
func (s *Service) RequireKeyRight(p access.Principal, right string) error {
	if s.closed.Load() {
		return ErrServiceClosed
	}
	return admitKey(p, right, func() error { return nil })
}

// RequireRecentOrKeyRight is RequireKeyRight for a write: a session needs a
// recent sign-in within Rules().RecentAuth (access.ErrRecentAuthRequired).
func (s *Service) RequireRecentOrKeyRight(p access.Principal, right string) error {
	r, err := s.begin()
	if err != nil {
		return err
	}
	return admitKey(p, right, func() error { return s.recentAuth(r, p) })
}

// admitKey is the one shape of both guards: a session gets session's
// answer, a key with right nil and one without it a *RightError, and anything
// else ErrSessionRequired.
func admitKey(p access.Principal, right string, session func() error) error {
	switch {
	case p.IsSession():
		return session()
	case !p.IsAPIKey():
		return ErrSessionRequired
	case !p.May(right):
		return &RightError{Right: right}
	}
	return nil
}

// admitPermission is RequireRecentOrKeyRight under right for a's principal,
// a session answering recent instead of recentAuth, then the principal's
// user: the zero Actor and a principal naming no user are
// ErrSessionRequired.
func admitPermission(r opRules, a Actor, right string, recent func(opRules, access.Principal) error) (access.Principal, error) {
	p, ok := a.Principal()
	if !ok {
		return access.Principal{}, ErrSessionRequired
	}
	if err := admitKey(p, right, func() error { return recent(r, p) }); err != nil {
		return access.Principal{}, err
	}
	if p.User == nil {
		return access.Principal{}, ErrSessionRequired
	}
	return p, nil
}

// begin is the first call of every operation: ErrServiceClosed after
// Shutdown began, else what the operation runs under throughout (opRules).
// An invalid Rules value fails the operation closed, logged at ERROR; no
// earlier value is reused.
func (s *Service) begin() (opRules, error) {
	if s.closed.Load() {
		return opRules{}, ErrServiceClosed
	}
	return s.loadRules()
}

// loadRules reads Config.Rules and resolves the method sets once, as begin
// does.
func (s *Service) loadRules() (opRules, error) { return s.loadRulesIn(context.Background(), nil) }

// loadRulesIn is loadRules inside the write tx.
func (s *Service) loadRulesIn(ctx context.Context, tx Tx) (opRules, error) {
	r, err := s.checkedRules(ctx, tx)
	if err != nil {
		if errors.Is(err, ErrRulesInvalid) {
			s.logger().Error("access.rules.invalid", "error", err, "detail", "the operation was refused")
		}
		return opRules{}, err
	}
	return operationRules(r.withDefaults()), nil
}

// rulesNowIn is what a write that makes an owner or takes a way to sign in
// decides under, read inside it: a save of the rules that went first has counted
// on what this write takes.
func (s *Service) rulesNowIn(ctx context.Context, tx Tx) (opRules, error) {
	r, err := s.loadRulesIn(ctx, tx)
	if err != nil {
		return opRules{}, refuse(err)
	}
	return r, nil
}

// checkedRules is readRules' answer once checkRules passes it.
func (s *Service) checkedRules(ctx context.Context, tx Tx) (Rules, error) {
	r, err := s.readRulesIn(ctx, tx)
	if err != nil {
		return Rules{}, err
	}
	return r, s.checkRules(r)
}

// commitRules is what a single sign-on write decides on, read again inside
// its Update so a reload published while the write waited is the one it
// commits under: invalid Rules, single sign-on now off (oidcOff, matching
// ErrOIDCUnavailable) and a provider binding other than binding, the one
// the operation began on (errPendingEnded), refuse. A Rules source outside
// the store can still change between this read and the commit.
func (s *Service) commitRules(ctx context.Context, tx Tx, binding []byte) (opRules, error) {
	r, err := s.loadRulesIn(ctx, tx)
	switch {
	case err != nil:
		return opRules{}, err
	case r.oidcOff != nil:
		return opRules{}, r.oidcOff
	case !bytes.Equal(r.oidc.Binding, binding):
		return opRules{}, errPendingEnded
	}
	return r, nil
}

// opRules is what one operation runs under, read once at its begin: the
// Rules with their defaults, and the sets Rules.Passkeys and Rules.OIDC
// resolve to. oidcOff is why single sign-on is off, nil while it is on.
type opRules struct {
	oidcOff  error
	passkeys wiring.PasskeyOps
	oidc     wiring.OIDCOps
	Rules
	passkeysOn bool
}

// operationRules is what an operation runs under with r.
func operationRules(r Rules) opRules {
	keys, keysOn := wiring.ResolvePasskeys(r.Passkeys)
	out := opRules{Rules: r, passkeys: keys, passkeysOn: keysOn, oidcOff: ErrOIDCUnavailable}
	if sso, on := wiring.ResolveOIDC(r.OIDC); on {
		out.oidc, out.oidcOff = sso, nil
	}
	return out
}

// passkeyOps answers the operation's passkey set, false while passkeys are
// unwired or off.
func (r *opRules) passkeyOps() (wiring.PasskeyOps, bool) { return r.passkeys, r.passkeysOn }

// oidcOps answers the operation's single sign-on set, or oidcOff: an error
// matching ErrOIDCUnavailable while single sign-on is unwired or off.
func (r *opRules) oidcOps() (wiring.OIDCOps, error) { return r.oidc, r.oidcOff }

// rpID is the operation's relying party ID, empty while passkeys are off.
func (r *opRules) rpID() string { return r.passkeys.ID }

// readRules is Config.Rules, its error an access.ErrAuthBackend logged by its
// type.
func (s *Service) readRules() (Rules, error) { return s.readRulesIn(context.Background(), nil) }

// readRulesIn is readRules inside the write tx.
func (s *Service) readRulesIn(ctx context.Context, tx Tx) (Rules, error) {
	r, err := s.rulesFn(ctx, tx)
	if err != nil {
		s.sometimes(ctx, slog.LevelError, "access.rules.unreadable", "error_type", errclass.Of(err), "detail", "the operation was refused")
		return Rules{}, fmt.Errorf("account: Config.Rules: %w: %w", access.ErrAuthBackend, err)
	}
	return r, nil
}

// checkRules is Rules.Validate plus checkWiring.
func (s *Service) checkRules(r Rules) error {
	if err := r.Validate(); err != nil {
		return err
	}
	return s.checkWiring(r)
}

// checkWiring is the rules Validate cannot see: a breach mode needs
// Config.Breach, RequireSecondFactor a wired second factor (Config.TOTP or
// Rules.Passkeys set), single sign-on a session cookie its callback receives,
// the rights it gives (checkRuleRights), and the kept single-user declaration
// refuses provisioning and registration. RFC 6265bis section 5.2: the
// provider's return is a cross-site navigation, which carries no Strict cookie,
// so a link or step-up callback would never see the session that began it.
func (s *Service) checkWiring(r Rules) error {
	switch {
	case r.Mail && s.mailer == nil:
		return &RulesError{Field: "Mail", Reason: "it needs Config.Mailer"}
	case r.Breach != BreachOff && s.breach == nil:
		return &RulesError{Field: "Breach", Reason: "a breach mode needs Config.Breach"}
	case r.RequireSecondFactor && s.totpUnwired && !wiring.PasskeysWired(r.Passkeys):
		return &RulesError{Field: fieldRequireSecondFactor, Reason: "no second factor is wired: set Config.TOTP or Rules.Passkeys"}
	case wiring.OIDCWired(r.OIDC) && s.authn.Cookie().SameSite == http.SameSiteStrictMode:
		return &RulesError{Field: fieldOIDC, Reason: "Config.Authenticator's session cookie is SameSite=Strict, which a single sign-on callback never receives; set SameSite to Lax"}
	case r.Provisioning.Enabled && s.singleUser:
		return &RulesError{Field: fieldProvisioning, Reason: "a single-user Policy admits no provisioned account"}
	case r.Registration != RegistrationOff && s.singleUser:
		return &RulesError{Field: fieldRegistration, Reason: "a single-user Policy admits no registration"}
	}
	return s.checkRuleRights(&r)
}

// totpOn reports whether a stored TOTP record counts under r, as it does until an
// owner turns TOTP off (Rules.DisableTOTP). Every reader of one asks it. A record
// counts in an app that names no key too: "it cannot be checked" is no "there is
// none", and an app that forgot Config.TOTP would let its person in by the password.
func totpOn(r opRules) bool { return !r.DisableTOTP }

// totpNew reports whether somebody can set up an authenticator app under r.
func (s *Service) totpNew(r opRules) bool { return totpOn(r) && !s.totp.Away }

// canEnrol reports whether u can set up a second factor on some page under r.
func (s *Service) canEnrol(ctx context.Context, tx Tx, r opRules, u *access.User) bool {
	return s.totpNew(r) || passkeysAllowed(ctx, tx, r.Rules, r.rpID(), u)
}

func (s *Service) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// stamp is now truncated to the millisecond, the precision a conforming
// store round-trips a time at. A time account stores and later compares
// with Equal is created here, or a millisecond store makes it unequal to
// itself.
func (s *Service) stamp() time.Time { return s.now().Truncate(time.Millisecond) }

// logCap is class's entry cap; a class with none gets 0, a LogPrune every
// store refuses, so a new class fails loudly until it has a cap.
func (s *Service) logCap(class LogClass) int {
	switch class {
	case LogClassChange:
		return s.logChanges
	case LogClassSession:
		return s.logSessions
	}
	return 0
}

func (s *Service) logger() *slog.Logger {
	if s.log != nil {
		return s.log
	}
	return slog.Default()
}
