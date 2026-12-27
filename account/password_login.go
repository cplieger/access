package account

import (
	"context"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// nameAttempt is a password sign-in's admission on canonical, in the order
// docs/configuration.md "Rate limiter" gives: a known browser (knownBrowser)
// is keyed on its user without reading the typed name; any other request
// goes on as a new device, its cookie set aside, through the IP check, the
// anonymous hash permit and the name's one user read. A full account window
// is masked (rule 1.7). It answers the user's ID, 0 for none, the known
// browser that backs a protected compare (backing nothing for a new
// device), and a new device's anonymous permit, which the caller releases.
func (s *Service) nameAttempt(ctx context.Context, ip ratelimit.IP, device access.Secret, canonical string) (res *ratelimit.Reservation, userID int64, known backing, anonymous hashPermit, err error) {
	browser, err := s.knownBrowser(ctx, device, canonical)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	u := browser.user
	var held hashPermit
	if u == nil {
		device = access.Secret{}
		if ipErr := s.limiter.CheckIP(ip); ipErr != nil {
			return nil, 0, nil, nil, ipErr
		}
		if held, err = s.hashes.anonymous(ctx); err != nil {
			return nil, 0, nil, nil, err
		}
		defer func() {
			if anonymous == nil { // not handed over: an error, or a panic
				held.Release()
			}
		}()
		if u, _, err = userByName(ctx, s.store, canonical); err != nil {
			return nil, 0, nil, nil, storeErr(err)
		}
	}
	key, generation := ratelimit.NameKey(canonical), uint64(0)
	if u != nil {
		key, userID, generation = ratelimit.UserKey(u.ID), u.ID, u.DeviceGeneration
	}
	if res, err = s.limiter.Attempt(ratelimit.Attempt{IP: ip, Account: key, Device: device, Generation: generation, MaskAccountLimit: true}); err != nil {
		return res, userID, nil, nil, err
	}
	return res, userID, browser, held, nil
}

// knownDevice is knownBrowser's answer: the user a known browser's cookie
// was sealed for, nil for none.
type knownDevice struct{ user *access.User }

func (k knownDevice) backs() bool { return k.user != nil }

// knownBrowser is the user device was sealed for when KnownBrowser admits it
// and that user, read by ID, holds canonical, is enabled and still holds the
// device generation the cookie seals, else none, with no store read when
// KnownBrowser does not admit it. It never reads the typed name.
func (s *Service) knownBrowser(ctx context.Context, device access.Secret, canonical string) (knownDevice, error) {
	id, generation, ok := s.limiter.KnownBrowser(device)
	if !ok {
		return knownDevice{}, nil
	}
	u, found, err := s.store.UserByID(ctx, id)
	switch {
	case err != nil:
		return knownDevice{}, storeErr(err)
	case !found || u == nil || u.ID != id || u.Username != canonical || !u.Enabled || u.DeviceGeneration != generation:
		return knownDevice{}, nil
	}
	return knownDevice{user: u}, nil
}

// Credentials is the input of PasswordLogin.
type Credentials struct {
	Password access.Secret
	Username string
}

// PasswordLogin is a password sign-in's step 1. It refuses a plain c and a
// bad name before any store call, then admits the attempt as nameAttempt
// says. It compares one counted hash, PasswordHash unless
// Rules.DisablePasswordLogin, locking at FailureCap; every other arm, a full
// account window included, is ErrInvalidCredentials after the same work.
func (s *Service) PasswordLogin(ctx context.Context, c Client, in Credentials) (LoginResult, error) { //nolint:gocritic // hugeParam: the request's Client and input, read once
	var box outbox
	defer s.send(&box)
	r, err := s.beginOver(c.Secure)
	if err != nil {
		return LoginResult{}, err
	}
	var (
		canonical string
		userID    int64
		a         *passwordAttempt
		reenabled bool
		known     backing
		anonymous hashPermit
	)
	defer func() {
		if anonymous != nil {
			anonymous.Release()
		}
	}()
	return s.signIn(ctx, &box, r, c, &sessionOp{
		method: access.MethodPassword,
		gate: admission{
			refusals: func() error {
				var nameErr error
				canonical, nameErr = canonicalUsername(in.Username)
				return nameErr
			},
			limit: func() (res *ratelimit.Reservation, err error) {
				res, userID, known, anonymous, err = s.nameAttempt(ctx, ratelimit.IPKey(c.IP()), c.Device, canonical)
				return res, err
			},
		},
		prepare: func(res *ratelimit.Reservation) error {
			a = s.newAttempt(res, userID, canonical)
			a.by, a.anonymous = known, anonymous
			a.passwordOff = r.DisablePasswordLogin
			return s.verifyCounted(ctx, a, in.Password, !a.res.Trusted())
		},
		in: func(ctx context.Context, tx Tx) (*access.User, error) {
			u, cleared, err := commitVerified(ctx, tx, a)
			if err != nil {
				return nil, err
			}
			reenabled = cleared
			return u, requireLocal(ctx, tx, u, ErrInvalidCredentials)
		},
		pend: func(ctx context.Context, tx Tx, _ *journal, u *access.User) (*pending, error, error) {
			return s.pendAt(ctx, tx, r, u, pageOrigin(c), a.res.Binding())
		},
		announce: func(j *journal, u *access.User, sess *access.Session) {
			at, actor := s.signInActor(u, sess)
			j.addReenabled(reenabled, a.ref, at, actor)
		},
	})
}
