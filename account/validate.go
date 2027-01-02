package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// countedMethods are the methods with failure records: a creating Update
// deletes the new name's records of each, and Me reports their locks. A
// temporary password counts as the password, typed on its form.
var countedMethods = []access.Method{access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode}

// canonicalUsername is the name rule of every creation path, run before any
// limiter call or hash: access.NormalizeUsername, then MaxUsernameLength. A
// person of a login service may have a name that is no address.
func canonicalUsername(name string) (string, error) {
	canonical, err := access.NormalizeUsername(name)
	switch {
	case errors.Is(err, access.ErrUsernameEmpty):
		return "", &UsernameError{Reason: ReasonEmpty}
	case err != nil:
		return "", &UsernameError{Reason: ReasonDisallowedCharacter}
	case len(canonical) > MaxUsernameLength:
		return "", &UsernameError{Reason: ReasonTooLong}
	}
	return canonical, nil
}

// canonicalAddress is canonicalUsername for a name a person or an admin
// types, which is a mail address (isAddress).
func canonicalAddress(name string) (string, error) {
	canonical, err := canonicalUsername(name)
	if err == nil && !isAddress(canonical) {
		err = &UsernameError{Reason: ReasonNotAnAddress}
	}
	if err != nil {
		return "", err
	}
	return canonical, nil
}

// isAddress reports whether a canonical name has the shape of a mail address:
// one "@", before it an ASCII dot-atom (RFC 5322 §3.2.3), so that no letter of
// another script imitates somebody's address, and behind it a host in its
// ASCII form. No dot is asked of the host, so an app without mail takes
// me@home.
func isAddress(name string) bool {
	local, host, found := strings.Cut(name, "@")
	return found && !slices.Contains(strings.Split(local, "."), "") && !strings.ContainsFunc(local, needsQuotes) && isHost(host)
}

func needsQuotes(r rune) bool { return r > unicode.MaxASCII || strings.ContainsRune(`"(),:;<>[\]`, r) }

func isHost(host string) bool {
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// checkPassword is the shared local password rule of every set path:
// length, the context of username and Rules.ForbiddenWords, then the
// common-password list. The breach lookup is checkBreach's.
func checkPassword(r opRules, username string, pw masked.Secret) error {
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
func (s *Service) checkBreach(ctx context.Context, r opRules, pw masked.Secret, charge func() error) error {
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
		s.logger().Warn("access.password.breach_unchecked", "error_type", errclass.Of(err), "detail", "the service for stolen passwords gave no answer, so the password was taken")
		return nil
	default:
		return err
	}
}

// anonymousLookup charges a breach lookup to c's IP request window.
func (s *Service) anonymousLookup(c Client) func() error {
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
