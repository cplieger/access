package account

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/sealed"
)

// Config configures a Service. It has no LogValue or Format: it is a
// construction input holding the caller's own key bytes, which New copies
// into masked state.
type Config struct {
	Store  Store
	Policy Policy // RightsPolicy or SingleOwnerPolicy, or the app's own
	// Authenticator owns the session cookie and timeouts; account reads both
	// from it and holds no copy. New installs the Service's second-factor
	// rule into it, so one Authenticator serves one Service.
	Authenticator *access.Authenticator
	Hasher        *access.Hasher
	Limiter       *ratelimit.Limiter
	// PendingSealer seals the pending cookie a not-linked single sign-on
	// callback sets; nil is an ephemeral sealer, whose links a restart
	// drops, and a non-nil Sealer must hold a key.
	PendingSealer *sealed.Sealer
	// Rules answers what the app's settings say now, all of one moment. It is
	// read once per operation and at every session verification and sweep (hot
	// reload), with a nil tx, so it must not block. A write whose outcome a save
	// of the settings can race (a single sign-on one, the single sign-on mode,
	// the session policy, a new owner, a way to sign in that is taken) reads it
	// again inside its Update and hands over ctx
	// and tx: an app that keeps its settings in the store of the accounts reads
	// them through tx there, and one that keeps them elsewhere ignores it.
	// Its error, for settings that cannot be read, refuses the operation as
	// access.ErrAuthBackend; no rule is taken as unset for it.
	Rules func(ctx context.Context, tx Tx) (Rules, error)
	// TOTP wires authenticator-app codes; the zero value wires none, and
	// New refuses a half-set value. Whoever has an authenticator app stored is asked
	// for it all the same, and no code passes: an app that takes them out for good
	// sets Rules.DisableTOTP.
	TOTP TOTPConfig
	// FirstOwner, when set, runs inside the write that creates the first
	// owner. New refuses one whose OwnerCodes holds a code outside errcode's
	// grammar, or one twice.
	FirstOwner FirstOwner
	// OnEvent receives every Event after its commit, in Seq order,
	// synchronously in the committing goroutine. It must not block. Delivery
	// is at most once; the security log, appended in the same Update, is
	// the durable record.
	OnEvent func(Event)
	// Mailer sends the mails of the sign-in. A Rules value with Mail is invalid
	// while it is nil.
	Mailer Mailer
	// Puzzle has a browser that no account knows work for a few seconds before each
	// further password try, once a name, an address or the whole app has had a few wrong
	// ones. Set it once the sign-in page solves the task of Service.SignInTask, as
	// @cplieger/ui's does. Without one, three wrong tries on a name, by anybody, keep its
	// person from signing in with a password on a new browser for an hour.
	Puzzle bool
	// Breach is the client for the breached-password check. A Rules value
	// whose Breach is not BreachOff is invalid while it is nil, at New and
	// at every later Rules() call.
	Breach *http.Client
	Logger *slog.Logger     // nil: slog.Default() at each log call
	Now    func() time.Time // nil: time.Now
	// Rights is what people and API keys may do in this app, in the order a
	// form shows it: the app's own, and of the access.Right constants those it
	// has a use for. Whoever has access.RightUsers manages the users who do not
	// have it and reads the lists and the security log; whoever has
	// access.RightAPIKeys makes API keys of their own. Empty is an app without
	// rights: a row asks for none, and only an owner manages users.
	Rights []Right
	// FailureKey is the HMAC-SHA256 key that names failure records: exactly
	// 32 bytes, required, persisted by the app beside its device-cookie key
	// ring. A new key orphans every record, which the next sweep prunes, so
	// rotating it resets every count and clears every lock with no
	// EventMethodLocked or EventMethodReenabled for them; keep it for the
	// store's lifetime. New copies it and keeps no reference to the slice.
	FailureKey []byte
	// CleanupInterval is how often expired sessions, tokens, pending
	// ceremonies, failure records of names that are not users and
	// security-log entries past LogMaxAge are swept, and locks reported;
	// zero means 5m. A pass that a panic from the Store ends logs one ERROR
	// naming the panic's type and stack, and the next interval runs every
	// leg again.
	CleanupInterval time.Duration
	// MaxPending bounds each of two in-memory tables, the passkey
	// registration ceremonies and a user's own passkey ceremonies; zero means
	// 10000. Pending sign-ins, enrolments and drafts have caps of their own.
	MaxPending int
	// LogMaxAge is how long a security-log entry is kept; zero means
	// DefaultLogMaxAge. Each sweep removes older entries, so one may stay up
	// to a CleanupInterval longer.
	LogMaxAge time.Duration
	// LogMaxChanges and LogMaxSessions cap the entries of LogClassChange and
	// LogClassSession; zero means DefaultLogMaxChanges and
	// DefaultLogMaxSessions. Every append removes its class's oldest entries
	// beyond the cap in the same Update, counted in LogClassStats.Evicted,
	// and New first drains a log already past a cap.
	LogMaxChanges  int
	LogMaxSessions int
}

// TOTPConfig wires TOTP. A set value needs an Issuer, and a Sealer or Away.
type TOTPConfig struct {
	// Sealer seals each TOTP secret at rest; keep its ring for the store's
	// lifetime, since a record no key opens cannot verify a code.
	Sealer *sealed.Sealer
	// Away says, in place of a Sealer, that its key is missing for this run. The
	// authenticator apps people have are asked for as ever, and each code is
	// ErrSecondFactorUnavailable. Nobody can set up another one (ErrTOTPDisabled),
	// since the next start could not open it.
	Away bool
	// Issuer names the app in an authenticator, the otpauth label's
	// prefix; it holds no colon, the Key Uri Format's label separator.
	Issuer string
}

// validate refuses a set value missing a field, a zero Sealer, one beside Away and
// an Issuer holding a colon.
func (t TOTPConfig) validate() error {
	switch {
	case t == TOTPConfig{}:
		return nil
	case t.Away && t.Sealer != nil:
		return errors.New("account: Config.TOTP.Away has a Sealer beside it; its key is missing, or it is not")
	case !t.Away && keyless(t.Sealer):
		return errors.New("account: Config.TOTP.Sealer is nil or holds no key; set Away while its key is missing, and leave Config.TOTP zero to wire no TOTP")
	case t.Issuer == "":
		return errors.New("account: Config.TOTP.Issuer is empty; leave Config.TOTP zero to wire no TOTP")
	case strings.Contains(t.Issuer, ":"):
		return fmt.Errorf("account: Config.TOTP.Issuer %q holds a colon, the otpauth label's separator", t.Issuer)
	}
	return nil
}

const (
	defaultCleanupInterval = 5 * time.Minute
	failureKeySize         = 32
)
