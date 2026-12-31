package account

import (
	"context"
	"errors"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/signinproof"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// SignInTask makes a task for a browser that signs in by password. It takes a second or a
// few to solve, counts once, and names nobody. access.ErrHashBusy is an app that has made
// as many as it makes in a second, and ErrNotFound one without Config.Puzzle.
func (s *Service) SignInTask(_ context.Context, c Client) (string, error) {
	if _, err := s.beginOver(c.Secure); err != nil {
		return "", err
	}
	if !s.puzzle {
		return "", ErrNotFound
	}
	if err := s.limiter.Task(ratelimit.IPKey(c.IP())); err != nil {
		return "", err
	}
	task, ok, err := s.proofs.Task()
	if err == nil && !ok {
		err = access.ErrHashBusy
	}
	return task, err
}

// proved reports whether a new browser's try on the typed name brought the proof of a
// task, which it uses up. One without is refused while the limiter asks for it.
func (s *Service) proved(ip ratelimit.IP, typed ratelimit.Account, proof masked.Secret) (bool, error) {
	if !s.puzzle {
		return false, nil
	}
	refusal := s.proofs.Check(proof.Reveal())
	if refusal == signinproof.None {
		return true, nil
	}
	if s.limiter.Suspect(ip, typed) {
		return false, needsProof(refusal)
	}
	return false, nil
}

// passwordAttempt is the limiter's PasswordAttempt. Where others have failed since proved
// looked, it asks for the proof too.
func (s *Service) passwordAttempt(a ratelimit.Attempt, typed ratelimit.Account, proved bool) (*ratelimit.Reservation, error) { //nolint:gocritic // hugeParam: PasswordAttempt's own form
	res, err := s.limiter.PasswordAttempt(a, typed, proved)
	if errors.Is(err, access.ErrTaskRequired) {
		err = needsProof(signinproof.Missing)
	}
	return res, err
}

// taskAhead reports whether whatever name is typed at c needs a proof now.
func (s *Service) taskAhead(c Client) bool {
	return s.puzzle && c.Secure && s.limiter.Suspect(ratelimit.IPKey(c.IP()), ratelimit.Account{})
}

// needsProof is access.ErrTaskRequired for why. It costs next to nothing and is charged to
// nobody: whoever tries passwords without a proof would use up, for everybody at their
// address, what the other ways to sign in need.
func needsProof(why signinproof.Refusal) error {
	return failreason.Wrap(access.ErrTaskRequired, why.String())
}
