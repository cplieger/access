package account

import (
	"context"
	"net/netip"
	"time"

	"github.com/cplieger/access"
)

// SecondFactorOff is what every admin has to know while no second factor is asked of
// everybody: that the app belongs into the home network alone, and that somebody used it
// from outside all the same.
type SecondFactorOff struct {
	FactorOff
	// Username is who used it last from outside, empty for nobody and for an account
	// that is gone.
	Username string
}

// outsideCounts is how long a use from outside counts after the last one, so that it is
// over once the way in is closed.
const outsideCounts = 30 * 24 * time.Hour

// SecondFactorOff answers since when Rules.RequireSecondFactor is off, when somebody first
// and last signed in or used their session from outside, and who the last was; the zero
// value while it is on. It is on once the rule has been applied, which an owner without a
// way in at home holds back. Thirty days after the last use from outside it names none,
// and the next one is a first again. An API key's use is none: no key has a second factor.
//
// An address from outside is one that is neither private, shared (100.64.0.0/10),
// link-local nor loopback. A device at home whose public IPv6 address reaches the app
// counts as outside too.
func (s *Service) SecondFactorOff(ctx context.Context) (SecondFactorOff, error) {
	if s.closed.Load() {
		return SecondFactorOff{}, ErrServiceClosed
	}
	return read(ctx, s, func(tx Tx) (out SecondFactorOff, err error) {
		if out.FactorOff, err = tx.FactorOff(ctx); err != nil {
			return out, err
		}
		if s.now().Sub(out.Last) >= outsideCounts {
			out.FactorOff = FactorOff{Since: out.Since}
		}
		if out.UserID == 0 {
			return out, nil
		}
		u, found, err := tx.UserByID(ctx, out.UserID)
		if found {
			out.Username = u.Username
		}
		return out, err
	})
}

// factorAppliedIn holds the stored FactorOff inside tx to the second-factor rule as it is
// applied now, on or off. It looks at each apply and not at a change of the rule alone: a
// store may have its policy from a time when it had no such record.
func (s *Service) factorAppliedIn(ctx context.Context, tx Tx, on bool) error {
	f, err := tx.FactorOff(ctx)
	if err != nil || f.Since.IsZero() == on {
		return err
	}
	f = FactorOff{}
	if !on {
		f.Since = s.stamp()
	}
	return tx.SetFactorOff(ctx, f)
}

// outsideIn records inside tx that a person came in at at from ip, when that is outside the
// home network and no second factor is asked of everybody. who answers their ID.
func outsideIn(ctx context.Context, tx Tx, ip netip.Addr, at time.Time, who func() (int64, error)) error {
	if !outside(ip) {
		return nil
	}
	f, err := tx.FactorOff(ctx)
	if err != nil || f.Since.IsZero() {
		return err
	}
	id, err := who()
	if err != nil || id == 0 {
		return err
	}
	if at.Sub(f.Last) >= outsideCounts {
		f.First = at
	}
	f.Last, f.UserID = at, id
	return tx.SetFactorOff(ctx, f)
}

// usedFromOutside is outsideIn for a use of the session under tokenHash.
func usedFromOutside(ctx context.Context, tx Tx, tokenHash access.Hash, act access.SessionActivity) error {
	ip, _ := netip.ParseAddr(act.IP) // the zero address, of nowhere, for an unknown one
	return outsideIn(ctx, tx, ip, act.At, func() (int64, error) {
		sess, found, err := tx.SessionByHash(ctx, tokenHash)
		if err != nil || !found {
			return 0, err
		}
		return sess.UserID, nil
	})
}

// sharedAddresses is RFC 6598's range, which a VPN such as Tailscale or NetBird gives
// its devices.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// outside reports whether ip is an address of the internet.
func outside(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !sharedAddresses.Contains(ip)
}
