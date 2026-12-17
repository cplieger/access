package account

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// countedMethods are the methods with failure records: a creating Update
// deletes the new name's records of each, and Me reports their locks. A
// temporary password counts as the password, typed on its form.
var countedMethods = []access.Method{access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode}

// canonicalUsername is the shared username rule of every creation path,
// run before any limiter call or hash: access.NormalizeUsername, then
// MaxUsernameLength runes.
func canonicalUsername(name string) (string, error) {
	canonical, err := access.NormalizeUsername(name)
	switch {
	case errors.Is(err, access.ErrUsernameEmpty):
		return "", &UsernameError{Reason: ReasonEmpty}
	case err != nil:
		return "", &UsernameError{Reason: ReasonDisallowedCharacter}
	case utf8.RuneCountInString(canonical) > MaxUsernameLength:
		return "", &UsernameError{Reason: ReasonTooLong}
	}
	return canonical, nil
}

// checkPassword is the shared local password rule of every set path:
// length, the context of username and Rules.ForbiddenWords, then the
// common-password list. The breach lookup is checkBreach's.
func checkPassword(r opRules, username string, pw access.Secret) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	text := pw.Reveal()
	if err := access.ValidatePasswordLength(text); err != nil {
		return err
	}
	if err := access.ValidatePasswordContext(text, access.PasswordContext{Username: username, ForbiddenWords: r.ForbiddenWords}); err != nil {
		return err
	}
	return access.ValidatePasswordCommon(text)
}

// checkBreach is a password set's breach lookup under r.Breach, after its
// operation's own limiter and checkPassword. charge counts the lookup on its
// caller's window first (anonymousLookup, accountLookup), its refusal being
// the answer with no call made; nil when the operation's begin counted the
// whole request. A counted lookup stays counted whatever it answers, and
// BreachOff charges and calls nothing. A caller whose ctx ended, before the
// charge or during the lookup, gets that context's error under either mode,
// with no WARN: fail-open covers only the breach service failing to answer.
func (s *Service) checkBreach(ctx context.Context, r opRules, pw access.Secret, charge func() error) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	if r.Breach == BreachOff {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("account: password check ended: %w", ctxErr)
	}
	if charge != nil {
		if err := charge(); err != nil {
			return err
		}
	}
	breached, err := access.CheckBreachedPassword(ctx, s.breach, pw.Reveal())
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("account: password check ended: %w", ctxErr)
	}
	switch {
	case breached:
		return &access.PasswordError{Reason: access.PasswordBreached}
	case err == nil:
		return nil
	case r.Breach == BreachFailOpen:
		s.logger().Warn("account: breached-password check unavailable; the password is accepted", "err", err)
		return nil
	default:
		return err
	}
}

// anonymousLookup charges a breach lookup to c's IP request window.
func (s *Service) anonymousLookup(c Client) func() error { //nolint:gocritic // hugeParam: the request's Client
	return func() error { return s.limiter.Request(ratelimit.IPKey(c.IP())) }
}

// accountLookup charges a breach lookup to acct's lookup window: the account
// a session or a sign-in ticket proved, or the name an invite reserves,
// whatever address each request comes from.
func (s *Service) accountLookup(acct ratelimit.Account) func() error {
	return func() error { return s.limiter.Lookup(acct) }
}

// checkName is the rule for a name a person types: access.NormalizeDisplayName
// at maxRunes, answering the form to store. A name that maps to empty answers
// "" with no error, for the caller to clear the field or refuse it.
func checkName(field, text string, maxRunes int) (string, error) {
	name, err := access.NormalizeDisplayName(text, maxRunes)
	switch {
	case errors.Is(err, access.ErrDisplayNameEmpty):
		return "", nil
	case errors.Is(err, access.ErrDisplayNameTooLong):
		return "", &TextError{Field: field, Reason: ReasonTooLong, MaxRunes: maxRunes}
	case err != nil:
		return "", &TextError{Field: field, Reason: ReasonDisallowedCharacter}
	}
	return name, nil
}
