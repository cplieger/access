package account

import (
	"context"
	"net/netip"

	"github.com/cplieger/access"
)

// SecondFactorOff is what every admin has to know while no second factor is asked of
// everybody: that the app belongs into the home network alone, and that somebody signed
// in from outside it all the same.
type SecondFactorOff struct {
	FactorOff
	// Username is who signed in last from outside, empty for nobody and for an account
	// that is gone.
	Username string
}

// SecondFactorOff answers since when Rules.RequireSecondFactor is off, and the sign-ins
// from outside since then; the zero value while it is on. It is on once the rule has
// been applied, which an owner without a way in at home holds back.
//
// An address from outside is one that is neither private, shared (100.64.0.0/10),
// link-local nor loopback. A device at home whose public IPv6 address reaches the app
// counts as outside too.
func (s *Service) SecondFactorOff(ctx context.Context) (SecondFactorOff, error) {
	if s.closed.Load() {
		return SecondFactorOff{}, ErrServiceClosed
	}
	return read(ctx, s, func(tx Tx) (out SecondFactorOff, err error) {
		if out.FactorOff, err = tx.FactorOff(ctx); err != nil || out.UserID == 0 {
			return out, err
		}
		u, found, err := tx.UserByID(ctx, out.UserID)
		if found {
			out.Username = u.Username
		}
		return out, err
	})
}

// factorSwitchedIn records inside tx that the second-factor rule was applied as on.
func (s *Service) factorSwitchedIn(ctx context.Context, tx Tx, on bool) error {
	var f FactorOff
	if !on {
		f.Since = s.stamp()
	}
	return tx.SetFactorOff(ctx, f)
}

// outsideIn records inside tx a sign-in of u by c from outside the home network, while
// no second factor is asked of everybody.
func (s *Service) outsideIn(ctx context.Context, tx Tx, c Client, u *access.User) error {
	if !outside(c.IP()) {
		return nil
	}
	f, err := tx.FactorOff(ctx)
	if err != nil || f.Since.IsZero() {
		return err
	}
	f.Last, f.UserID = s.stamp(), u.ID
	if f.First.IsZero() {
		f.First = f.Last
	}
	return tx.SetFactorOff(ctx, f)
}

// sharedAddresses is RFC 6598's range, which a VPN such as Tailscale or NetBird gives
// its devices.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// outside reports whether ip is an address of the internet.
func outside(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !sharedAddresses.Contains(ip)
}
