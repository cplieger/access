package account

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/cplieger/access"
	"github.com/cplieger/go/masked"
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

// checkPassword is the shared password rule of every set path: length, the
// context of username and Rules.ForbiddenWords, the common-password list,
// then the breach check per r.Breach. A caller whose ctx ended during the
// breach check gets that context's error under either mode, with no WARN:
// fail-open covers only the breach service failing to answer.
func (s *Service) checkPassword(ctx context.Context, r opRules, username string, pw masked.Secret) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	text := pw.Reveal()
	if err := access.ValidatePasswordLength(text); err != nil {
		return err
	}
	if err := access.ValidatePasswordContext(text, access.PasswordContext{Username: username, ForbiddenWords: r.ForbiddenWords}); err != nil {
		return err
	}
	if err := access.ValidatePasswordCommon(text); err != nil {
		return err
	}
	if r.Breach == BreachOff {
		return nil
	}
	breached, err := access.CheckBreachedPassword(ctx, s.breach, text)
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

// checkName is the rule for a name a person types: access.NormalizeDisplayName
// at maxRunes, answering the form to store. A name that maps to empty answers
// "" with no error, for the caller to clear the field or refuse it.
func checkName(field, text string, maxRunes int) (string, error) {
	name, err := access.NormalizeDisplayName(text, maxRunes)
	switch {
	case errors.Is(err, access.ErrDisplayNameEmpty):
		return "", nil
	case errors.Is(err, access.ErrDisplayNameTooLong):
		return "", &TextError{Field: field, Reason: ReasonTooLong}
	case err != nil:
		return "", &TextError{Field: field, Reason: ReasonDisallowedCharacter}
	}
	return name, nil
}
