package account

import "github.com/cplieger/access"

// transport is access.ErrHTTPSRequired for a plain request (secure false):
// no operation that takes, presents or issues a credential serves one. KeySelf alone,
// which does none of that, takes an API key over plain HTTP.
func transport(secure bool) error {
	if secure {
		return nil
	}
	return access.ErrHTTPSRequired
}

// beginOver is begin, then transport: an operation's head, ahead of every
// other check, limiter charge and store read, so a refused plain request
// costs nothing and its answer never depends on its input.
func (s *Service) beginOver(secure bool) (opRules, error) {
	r, err := s.begin()
	if err != nil {
		return opRules{}, err
	}
	if err := transport(secure); err != nil {
		return opRules{}, err
	}
	return r, nil
}

// secure is a's transport as the transport checks read it: an out-of-band
// actor crossed no network, and any other is its principal's.
func (a Actor) secure() bool {
	return a.kind == actorOutOfBand || a.principal.Secure
}
