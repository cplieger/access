package account

import (
	"context"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// nameAttempt is a password sign-in's admission on canonical, in the order
// docs/configuration.md "Rate limiter" gives. A full window of its address ends
// it before anything is read, but for a cookie of a known browser, whose tries
// count nowhere but on itself. Such a browser (knownBrowser) is keyed on its user
// without reading the typed name; any other request goes on as a new
// one, its cookie set aside, once it has brought a proof where one is asked for
// (proved), through the anonymous hash permit, which one try on a
// name holds at a time (newBrowserPermit), and the name's one user read. A full
// account window is masked (rule 1.7). It answers the user's ID, 0 for none, the
// known browser that backs a protected compare (backing nothing for a new one), and
// a new one's anonymous permit, which the caller releases.
func (s *Service) nameAttempt(ctx context.Context, c Client, canonical string, in *Credentials) (res *ratelimit.Reservation, userID int64, known backing, anonymous hashPermit, err error) {
	ip := ratelimit.IPKey(c.IP())
	ipErr := s.limiter.CheckIP(ip)
	if ipErr != nil && c.Device.IsZero() {
		return nil, 0, nil, nil, ipErr
	}
	browser, err := s.knownBrowser(ctx, c, canonical)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	u := browser.user
	if u == nil && ipErr != nil {
		return nil, 0, nil, nil, ipErr
	}
	var (
		held   hashPermit
		typed  ratelimit.Account // of a new browser, where the app asks for proofs
		proved bool
	)
	key := ratelimit.NameKey(canonical)
	if u == nil {
		if u, held, proved, err = s.newBrowserUser(ctx, ip, canonical, in); err != nil {
			return nil, 0, nil, nil, err
		}
		defer func() {
			if anonymous == nil { // not handed over: an error, or a panic
				held.Release()
			}
		}()
		if s.puzzle {
			typed = key
		}
	}
	if u != nil {
		key, userID = ratelimit.UserKey(u.ID), u.ID
	}
	if res, err = s.passwordAttempt(ratelimit.Attempt{IP: ip, Account: key, Browser: browser.id, MaskAccountLimit: true}, typed, proved); err != nil {
		return res, userID, nil, nil, err
	}
	return res, userID, browser, held, nil
}

// newBrowserUser is who holds the typed name, nil for nobody, once a new browser has
// brought the proof it may have to and has its permit, which the caller releases.
func (s *Service) newBrowserUser(ctx context.Context, ip ratelimit.IP, canonical string, in *Credentials) (u *access.User, held hashPermit, proved bool, err error) {
	if proved, err = s.proved(ip, ratelimit.NameKey(canonical), in.SolvedTask); err != nil {
		return nil, nil, false, err
	}
	permit, err := s.newBrowserPermit(ctx, canonical, in.Password)
	if err != nil {
		return nil, nil, false, err
	}
	defer func() {
		if held == nil { // not handed over: an error, or a panic
			permit.Release()
		}
	}()
	if u, _, err = lookup(ctx, s, func(tx Tx) (*access.User, bool, error) { return userByName(ctx, tx, canonical) }); err != nil {
		return nil, nil, false, err
	}
	return u, permit, proved, nil
}

// signedInOn is knownBrowser's answer: the user whose browser the request
// comes from, nil for none, and the browser's ID.
type signedInOn struct {
	user *access.User
	id   string
}

func (k signedInOn) backs() bool { return k.user != nil }

// knownBrowser is the user of the known browser c comes from, when that user
// holds canonical and is enabled and Limiter.Known has room for it, else
// none. It never reads the typed name, and a value that is no browser's token
// costs no store read.
func (s *Service) knownBrowser(ctx context.Context, c Client, canonical string) (signedInOn, error) {
	tokens := tokensOf(c)
	if len(tokens) == 0 {
		return signedInOn{}, nil
	}
	on, err := read(ctx, s, func(tx Tx) (signedInOn, error) {
		for _, token := range tokens {
			on, err := s.signedInOnIn(ctx, tx, token, canonical)
			if err != nil || on.user != nil {
				return on, err
			}
		}
		return signedInOn{}, nil
	})
	if err != nil || on.user == nil || !s.limiter.Known(on.id) {
		return signedInOn{}, err
	}
	return on, nil
}

// signedInOnIn is the known browser tx holds token for, when its user is enabled
// and holds canonical.
func (s *Service) signedInOnIn(ctx context.Context, tx Tx, token masked.Secret, canonical string) (signedInOn, error) {
	b, known, err := s.browserByToken(ctx, tx, token)
	if err != nil || !known {
		return signedInOn{}, err
	}
	u, found, err := tx.UserByID(ctx, b.UserID)
	if err != nil || !found || u == nil || u.ID != b.UserID || u.Username != canonical || !u.Enabled {
		return signedInOn{}, err
	}
	return signedInOn{user: u, id: b.ID}, nil
}

// Credentials is the input of PasswordLogin.
type Credentials struct {
	Password masked.Secret
	Username string
	// SolvedTask is what solving SignInTask's task gave, which counts for this try alone; empty
	// where the sign-in was not asked for one.
	SolvedTask masked.Secret
}

// PasswordLogin is a password sign-in's step 1. It refuses a plain c and a
// bad name before any store call, then admits the attempt as nameAttempt
// says. It compares one counted hash, the live temporary password, else
// PasswordHash, locking at FailureCap;
// every other arm, a full account window and a password that rests under
// Rules.OwnerPasswordsOnly included, is ErrInvalidCredentials after the same work.
func (s *Service) PasswordLogin(ctx context.Context, c Client, in Credentials) (LoginResult, error) {
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err
	}
	var (
		canonical string
		userID    int64
		a         *passwordAttempt
		reenabled bool
		temporary access.TemporaryPassword
		unlock    func()
		known     backing
		anonymous hashPermit
	)
	defer func() {
		if unlock != nil {
			unlock()
		}
		if anonymous != nil {
			anonymous.Release()
		}
	}()
	res, refused := s.signIn(ctx, r, c, &sessionOp{
		method: access.MethodPassword,
		gate: admission{
			refusals: func() error {
				var nameErr error
				canonical, nameErr = canonicalUsername(in.Username)
				return nameErr
			},
			limit: func() (res *ratelimit.Reservation, err error) {
				res, userID, known, anonymous, err = s.nameAttempt(ctx, c, canonical, &in)
				return res, err
			},
		},
		prepare: func(res *ratelimit.Reservation) error {
			a = s.newAttempt(res, userID, canonical)
			a.by, a.anonymous = known, anonymous
			var lockErr error
			if unlock, lockErr = s.lockAccount(ctx, a.ref.Name); lockErr != nil {
				return busy(lockErr)
			}
			a.signIn, a.ownerOnly = true, r.OwnerPasswordsOnly
			return s.verifyCounted(ctx, a, in.Password, !a.res.Known())
		},
		reserve: func() (*pendingSlot, error) {
			if !a.viaTemporary {
				return nil, nil
			}
			return s.pending.reserve(purposeSignIn, a.user.ID, s.now())
		},
		in: func(tx Tx) (*access.User, error) {
			reenabled = false
			if a.viaTemporary {
				u, rec, err := s.liveTemporaryIn(ctx, tx, a.user.ID, a.verified)
				temporary = rec
				return u, err
			}
			u, cleared, err := commitVerified(ctx, tx, a)
			if err != nil {
				return nil, err
			}
			reenabled = cleared
			return u, requirePassword(ctx, tx, &r.Rules, u)
		},
		pend: func(tx Tx, j *journal, u *access.User, full error) (*pending, error, error) {
			if !a.viaTemporary {
				return s.pendAt(ctx, tx, r, u, pageOrigin(c), a.res.Binding())
			}
			entry, refused, cleared, err := s.pendTemporary(ctx, tx, j, r, pageOrigin(c), a, u, &temporary, full)
			reenabled = cleared
			return entry, refused, err
		},
		announce: func(j *journal, u *access.User, sess *access.Session) {
			at, actor := s.signInActor(u, sess)
			j.addReenabled(reenabled, a.ref, at, actor)
		},
	})
	return res, failreason.About(refused, userID)
}
