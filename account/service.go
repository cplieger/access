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
	"github.com/cplieger/access/internal/nilcheck"
	"github.com/cplieger/access/internal/scopetoken"
	"github.com/cplieger/access/internal/sessionrule"
	"github.com/cplieger/access/internal/warnlimit"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/keylock"
)

// Service runs the account operations over one Store. Build it with New and
// stop it with Shutdown.
type Service struct {
	store   Store
	policy  Policy
	authn   *access.Authenticator
	hashes  hashShares
	limiter *ratelimit.Limiter
	// passkeys and oidc are Config.Passkeys and Config.OIDC, each resolved
	// once per operation; commitRules resolves oidc again inside a write.
	passkeys wiring.Passkeys
	oidc     wiring.OIDC
	// pendingSealer is Config.PendingSealer, or the ephemeral sealer New
	// made for a nil one.
	pendingSealer *access.Sealer
	rulesFn       func() Rules
	onEvent       func(Event)
	breach        *http.Client
	log           *slog.Logger
	clock         func() time.Time
	pending       *pendingCache
	logins        loginCeremonies
	ready         *readiness // each sign-in method's last observed readiness
	// steps orders the steps of one pending sign-in: a step holds its
	// ticket's lock from its read of the ticket until its answer is settled
	// in the cache.
	steps *keylock.Set[string]
	// codeLocks orders an admin code's issue and its redemption for one
	// user ID: each holds it around its Update and its code table step,
	// never inside an Update, and its events are delivered after its release
	// (outbox).
	codeLocks *keylock.Set[int64]
	codes     *adminCodes
	// allowance bounds the untrusted counted attempts between two
	// failure-record prunes.
	allowance *allowance
	// unverifiable holds the unverifiableKey of every ERROR
	// reportUnverifiable logged.
	unverifiable sync.Map
	cancel       context.CancelFunc
	done         chan struct{}
	hooks        testHooks
	// failureKey is Config.FailureKey, masked; it is revealed only to build
	// each failure-record HMAC, so no field holds the key or a keyed HMAC.
	failureKey access.Secret
	adminScope string
	usersScope string
	keysScope  string
	totp       TOTPConfig
	firstOwner FirstOwner
	// applied is the session policy the store records, as the last
	// committed apply wrote or read it.
	applied atomic.Pointer[SessionPolicy]
	// held is the configured policy whose second-factor rule the last
	// apply held off for an owner's missing break-glass path.
	held        atomic.Pointer[SessionPolicy]
	policyWarn  warnlimit.Limiter
	heldLog     warnlimit.Limiter
	interval    time.Duration
	logMaxAge   time.Duration
	logChanges  int
	logSessions int
	// applying serializes the applies of the session policy.
	applying sync.Mutex
	closed   atomic.Bool
	// singleUser is Config.Policy.SingleUser() as New read it; no later
	// answer of the Policy changes a rule.
	singleUser bool
}

// testHooks are set only from export_test.go; every nil hook is skipped.
type testHooks struct {
	// wrapHasher wraps Config.Hasher, to count or stall its reservations.
	wrapHasher func(hashing) hashing
	// betweenSessionCalls runs on the sweep goroutine after a full
	// CleanupExpiredSessions call's events are delivered, before the next.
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
	// codeCounted runs once a code's count Update returned, whether it
	// stored a count or not, before its success Update.
	codeCounted func(ctx context.Context)
	// stepLockWait runs before a step waits on its ticket's lock.
	stepLockWait func(ctx context.Context)
	// codeLockWait runs before an admin code's issue or redemption waits on
	// its user's lock.
	codeLockWait func(ctx context.Context, userID int64)
	// sweepContext wraps the sweep's ctx, so a test store can tell the
	// sweep's calls from the calls the test makes.
	sweepContext func(ctx context.Context) context.Context
}

// New refuses a nil collaborator, a FailureKey that is not 32 bytes, a
// half-set TOTP, a keyless PendingSealer, a key scope that is not one RFC
// 6750 scope-token or equals another, a SameSite=Strict session cookie
// beside a wired OIDC, a negative CleanupInterval, MaxPending or Log* field
// and a Rules() value checkRules refuses, each naming its field. It trims
// the security log, moves the failure records to their user-ID names once
// (moveFailureKeys), sweeps the failure records and applies the session
// policy, returning any one's error, then sweeps until Shutdown.
func New(ctx context.Context, cfg Config) (*Service, error) { //nolint:gocritic // hugeParam: a construction input, read once
	return newService(ctx, cfg, testHooks{})
}

func newService(ctx context.Context, cfg Config, hooks testHooks) (*Service, error) { //nolint:gocritic // hugeParam: as New
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	s := &Service{
		store:         cfg.Store,
		policy:        cfg.Policy,
		authn:         cfg.Authenticator,
		hashes:        hashShares{hasherOf{cfg.Hasher}},
		limiter:       cfg.Limiter,
		passkeys:      cfg.Passkeys,
		oidc:          cfg.OIDC,
		pendingSealer: cfg.PendingSealer,
		rulesFn:       cfg.Rules,
		onEvent:       cfg.OnEvent,
		breach:        cfg.Breach,
		log:           cfg.Logger,
		clock:         cfg.Now,
		hooks:         hooks,
		adminScope:    cfg.AdminScope,
		usersScope:    cfg.ManageUsersScope,
		keysScope:     cfg.CreateKeysScope,
		failureKey:    access.NewSecret(string(cfg.FailureKey)),
		interval:      cfg.CleanupInterval,
		logMaxAge:     cmp.Or(cfg.LogMaxAge, DefaultLogMaxAge),
		logChanges:    cmp.Or(cfg.LogMaxChanges, DefaultLogMaxChanges),
		logSessions:   cmp.Or(cfg.LogMaxSessions, DefaultLogMaxSessions),
		done:          make(chan struct{}),
		allowance:     newAllowance(),
		steps:         keylock.New(strings.Compare),
		codeLocks:     keylock.New(cmp.Compare[int64]),
		codes:         newAdminCodes(),
		singleUser:    cfg.Policy.SingleUser(),
		totp:          cfg.TOTP,
		firstOwner:    cfg.FirstOwner,
	}
	if hooks.wrapHasher != nil {
		s.hashes.h = hooks.wrapHasher(s.hashes.h)
	}
	if s.interval == 0 {
		s.interval = defaultCleanupInterval
	}
	if s.pendingSealer == nil {
		s.pendingSealer = access.NewEphemeralSealer()
	}
	maxPending := cfg.MaxPending
	if maxPending == 0 {
		maxPending = defaultMaxPending
	}
	s.pending = newPendingCache(maxPending)
	rules := cfg.Rules()
	if err := s.checkRules(rules); err != nil {
		return nil, err
	}
	if err := s.drainLog(ctx); err != nil {
		return nil, err
	}
	if err := s.moveFailureKeys(ctx); err != nil {
		return nil, err
	}
	if err := s.sweepFailures(ctx); err != nil {
		return nil, err
	}
	if err := s.checkStoredMode(ctx); err != nil {
		return nil, err
	}
	s.ready = &readiness{}
	if _, err := s.ready.observe(s.now, func() ([]MethodReady, error) {
		return s.methodStates(s.operationRules(rules.withDefaults())), nil
	}); err != nil {
		return nil, err
	}
	op := s.operationRules(rules.withDefaults())
	s.logNoPath(op)
	if err := s.markOwners(ctx, op); err != nil {
		return nil, err
	}
	var box outbox
	_, err := s.applyPolicy(ctx, &box, true)
	s.send(&box)
	if err != nil {
		return nil, err
	}
	sessionrule.Install(s.authn, s.verifyPolicy, s.appliedRule)
	sweepCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	if hooks.sweepContext != nil {
		sweepCtx = hooks.sweepContext(sweepCtx)
	}
	s.cancel = cancel
	go s.run(sweepCtx)
	return s, nil
}

// validateScopes refuses a set scope that is not one scope-token, and two
// equal set scopes.
func validateScopes(admin, users, keys string) error {
	scopes := map[string]string{}
	for _, f := range []struct{ name, scope string }{
		{"AdminScope", admin},
		{"ManageUsersScope", users},
		{"CreateKeysScope", keys},
	} {
		if f.scope == "" {
			continue
		}
		if !scopetoken.Valid(f.scope) {
			return fmt.Errorf("account: Config.%s %q is not an RFC 6750 scope-token", f.name, f.scope)
		}
		if other, dup := scopes[f.scope]; dup {
			return fmt.Errorf("account: Config.%s equals Config.%s; no scope may grant another", f.name, other)
		}
		scopes[f.scope] = f.name
	}
	return nil
}

// checkSessionCookie refuses a SameSite=Strict session cookie while
// cfg.OIDC is wired. RFC 6265bis section 5.2: the provider's return is a
// cross-site navigation, which carries no Strict cookie, so a link or
// step-up callback would never see the session that began it.
func checkSessionCookie(cfg *Config) error {
	if wiring.OIDCWired(cfg.OIDC) && cfg.Authenticator.Cookie().SameSite == http.SameSiteStrictMode {
		return errors.New("account: Config.Authenticator's session cookie is SameSite=Strict, which a single sign-on callback never receives; set SameSite to Lax while Config.OIDC is wired")
	}
	return nil
}

func validateConfig(cfg Config) error { //nolint:gocritic // hugeParam: as New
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
	if err := checkSessionCookie(&cfg); err != nil {
		return err
	}
	if err := validateScopes(cfg.AdminScope, cfg.ManageUsersScope, cfg.CreateKeysScope); err != nil {
		return err
	}
	if err := cmp.Or(cfg.TOTP.validate(), checkFirstOwner(cfg.FirstOwner)); err != nil {
		return err
	}
	if cfg.PendingSealer != nil && cfg.PendingSealer.IsZero() {
		return errors.New("account: Config.PendingSealer holds no key; leave it nil for an ephemeral sealer")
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

// Shutdown stops the sweep and waits for a sweep in progress, or returns
// ctx's error when ctx ends first; the sweep then still delivers the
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
func (s *Service) Origins() []access.Origin {
	r, err := s.loadRules()
	if err != nil {
		return nil
	}
	var out []access.Origin
	for _, raw := range append([]string{r.HTTPSOrigin}, r.Origins...) {
		// An unset HTTPSOrigin is "", which ParseOrigin refuses.
		if o, err := access.ParseOrigin(raw); err == nil {
			out = append(out, o)
		}
	}
	return out
}

// AdminScope returns Config.AdminScope.
func (s *Service) AdminScope() string { return s.adminScope }

// ManageUsersScope returns Config.ManageUsersScope.
func (s *Service) ManageUsersScope() string { return s.usersScope }

// CreateKeysScope returns Config.CreateKeysScope.
func (s *Service) CreateKeysScope() string { return s.keysScope }

// RequireRecentAuth is access.RequireRecentAuth with the current
// Rules().RecentAuth and Config.Now; accesshttp's recent_auth guard calls it.
// An invalid Rules() value is ErrRulesInvalid.
func (s *Service) RequireRecentAuth(p access.Principal) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, err := s.begin()
	if err != nil {
		return err
	}
	return s.recentAuth(r, p)
}

func (s *Service) recentAuth(r opRules, p access.Principal) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its Principal
	return access.RequireRecentAuth(p, r.RecentAuth, s.now())
}

// RequireRecentFullAuth is access.RequireRecentFullAuth with the current
// Rules().RecentAuth and Config.Now, for an app's own change to how anyone
// signs in, who the app believes a client is, or where a secret goes. An
// invalid Rules() value is ErrRulesInvalid.
func (s *Service) RequireRecentFullAuth(p access.Principal) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, err := s.begin()
	if err != nil {
		return err
	}
	return s.recentFullAuth(r, p)
}

func (s *Service) recentFullAuth(r opRules, p access.Principal) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its Principal
	return access.RequireRecentFullAuth(p, r.RecentAuth, s.now())
}

// RequireKeyScope admits p to an operation that scope opens to keys beside
// every session: nil for a session, or for a principal the built-in API-key
// verifier produced (access.Principal.IsAPIKey) carrying scope when scope is
// non-empty. Otherwise ErrSessionRequired when scope is empty, and
// ErrScopeRequired. It reads the request's principal only: the operation it
// guards re-reads a key's authority inside its transaction.
func (s *Service) RequireKeyScope(p access.Principal, scope string) error { //nolint:gocritic // hugeParam: as RequireRecentAuth
	if s.closed.Load() {
		return ErrServiceClosed
	}
	return admitKey(p, scope, func() error { return nil })
}

// RequireKeyPermission admits p to an operation that scope opens to keys:
// nil for a full session within Rules().RecentAuth, or for a built-in
// API-key principal (access.Principal.IsAPIKey) carrying scope when scope is
// non-empty. Otherwise the session answers of RequireRecentAuth
// (ErrSessionRequired, ErrRecentAuthRequired), and ErrScopeRequired for a
// key, a custom verifier's principal or a bypass principal when scope is
// set. It reads the request's principal only: the write it guards
// re-checks a key's authority inside its Update.
func (s *Service) RequireKeyPermission(p access.Principal, scope string) error { //nolint:gocritic // hugeParam: as RequireRecentAuth
	r, err := s.begin()
	if err != nil {
		return err
	}
	return admitKey(p, scope, func() error { return s.recentAuth(r, p) })
}

// admitKey is the one shape of both guards: a session gets session's
// answer, an empty scope ErrSessionRequired, a key carrying scope nil, and
// anything else ErrScopeRequired.
func admitKey(p access.Principal, scope string, session func() error) error { //nolint:gocritic // hugeParam: as RequireRecentAuth
	switch {
	case p.IsSession():
		return session()
	case scope == "":
		return ErrSessionRequired
	case p.IsAPIKey() && p.HasScope(scope):
		return nil
	default:
		return ErrScopeRequired
	}
}

// admitPermission is RequireKeyPermission under scope for a's principal,
// a session answering recent instead of recentAuth, then the principal's
// user: the zero Actor and a principal naming no user are
// ErrSessionRequired.
func admitPermission(r opRules, a Actor, scope string, recent func(opRules, access.Principal) error) (access.Principal, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and its Actor
	p, ok := a.Principal()
	if !ok {
		return access.Principal{}, ErrSessionRequired
	}
	if err := admitKey(p, scope, func() error { return recent(r, p) }); err != nil {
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
func (s *Service) loadRules() (opRules, error) {
	r := s.rulesFn()
	if err := s.checkRules(r); err != nil {
		s.logger().Error("account: Config.Rules returned invalid rules; the operation is refused", "err", err)
		return opRules{}, err
	}
	return s.operationRules(r.withDefaults()), nil
}

// commitRules is what a single sign-on write decides on, read again inside
// its Update so a reload published while the write waited is the one it
// commits under: invalid Rules, single sign-on now off (oidcOff, matching
// ErrOIDCUnavailable) and a provider binding other than binding, the one
// the operation began on (errPendingEnded), refuse. A Rules source outside
// the store can still change between this read and the commit.
func (s *Service) commitRules(binding []byte) (opRules, error) {
	r, err := s.loadRules()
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
// Rules with their defaults, and the sets Config.Passkeys and Config.OIDC
// resolved to, so one operation never mixes two relying parties or two
// providers. oidcOff is why single sign-on is off, nil while it is on.
type opRules struct {
	oidcOff  error
	passkeys wiring.PasskeyOps
	oidc     wiring.OIDCOps
	Rules
	passkeysOn bool
}

// operationRules resolves Config.Passkeys and Config.OIDC once for an
// operation under r. Wired single sign-on is off, unresolved, while r
// holds it off (ErrOIDCMultiFactorUnset).
func (s *Service) operationRules(r Rules) opRules { //nolint:gocritic // hugeParam: as withDefaults
	keys, keysOn := wiring.ResolvePasskeys(s.passkeys)
	out := opRules{Rules: r, passkeys: keys, passkeysOn: keysOn, oidcOff: ErrOIDCUnavailable}
	if wiring.OIDCWired(s.oidc) && r.multiFactorUnset() {
		out.oidcOff = ErrOIDCMultiFactorUnset
	} else if sso, on := wiring.ResolveOIDC(s.oidc); on {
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

// checkRules is Rules.Validate plus checkWiring.
func (s *Service) checkRules(r Rules) error { //nolint:gocritic // hugeParam: as Rules.Validate
	if err := r.Validate(); err != nil {
		return err
	}
	return s.checkWiring(r)
}

// checkWiring is the rules Validate cannot see: a breach mode needs
// Config.Breach, RequireSecondFactor a wired second factor (Config.TOTP or
// Config.Passkeys set), and the kept single-user declaration refuses
// provisioning and registration.
func (s *Service) checkWiring(r Rules) error { //nolint:gocritic // hugeParam: as Rules.Validate
	switch {
	case r.Breach != BreachOff && s.breach == nil:
		return &RulesError{Field: "Breach", Reason: "a breach mode needs Config.Breach"}
	case r.RequireSecondFactor && s.totp.Sealer == nil && !wiring.PasskeysWired(s.passkeys):
		return &RulesError{Field: fieldRequireSecondFactor, Reason: "no second factor is wired: set Config.TOTP or Config.Passkeys"}
	case r.Provisioning.Enabled && s.singleUser:
		return &RulesError{Field: "Provisioning", Reason: "a single-user Policy admits no provisioned account"}
	case r.Registration != RegistrationOff && s.singleUser:
		return &RulesError{Field: fieldRegistration, Reason: "a single-user Policy admits no registration"}
	}
	return nil
}

// totpOn reports whether TOTP is usable under r: wired by Config.TOTP and
// not turned off by Rules.DisableTOTP. Every reader of a TOTP record asks
// it, so a record reads as absent while it is false.
func (s *Service) totpOn(r opRules) bool { return s.totp.Sealer != nil && !r.DisableTOTP } //nolint:gocritic // hugeParam: the operation's one Rules value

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
