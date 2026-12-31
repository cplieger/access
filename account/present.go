package account

import (
	"context"

	"github.com/cplieger/access"
)

// PagePresent reports that a page of p's session is open in front of its person,
// which counts as a use of it: [access.Authenticator.KeepAlive] with that reason.
// The browser client calls its route while the page can be seen. Any principal but
// a session is ErrSessionRequired.
func (s *Service) PagePresent(ctx context.Context, p access.Principal) error {
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if _, err := requireSession(p); err != nil {
		return err
	}
	return s.authn.KeepAlive(ctx, p, "a page is open in front")
}
