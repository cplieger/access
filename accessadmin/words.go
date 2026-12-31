package accessadmin

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

const (
	codeFailed      = "internal_error"
	codeUnavailable = "accounts_unavailable"
)

// words is the code of err, a refusal of req, and the sentence that says what
// to do. u is the user as before the command, nil when there is none.
func (h *handler) words(req *request, u *access.User, err error) (code, say string) {
	user, admin, typed := cmp.Or(req.User, "the owner"), h.cfg.Program+" admin ", typable(req.User)
	password := "after this, " + user + " could not sign in with their password any more; use " + admin + temporaryPassword + " --reset-second-factor " + typed
	noFactor := password
	if u != nil && !u.OIDC.IsZero() {
		noFactor += ", unless they sign in by single sign-on"
	}
	for _, w := range []struct {
		err       error
		code, say string
	}{
		{errNotOpen, codeUnavailable, "the accounts are not open; the server's log says why"},
		{account.ErrServiceClosed, codeUnavailable, "the server is stopping"},
		{access.ErrAuthBackend, codeUnavailable, "the accounts cannot be read or written: the disk may be full or the file damaged; the server's log names the kind of error"},
		{errSetUpFirst, "setup_required", "nobody has set the app up yet; use " + admin + setupToken + ", which prints the code for its owner. Whoever sets it up with the address of somebody in the backup is that person again, as the owner. Then repeat this command for " + user},
		{account.ErrNotSingleUser, "user_required", "there are several owners; name the one the key belongs to"},
		{account.ErrSetupComplete, "setup_complete", "the app is set up already; for somebody who cannot sign in, use " + admin + temporaryPassword + " <user>"},
		{account.ErrSSOLinked, "sso_linked", user + " signs in by single sign-on. If their account there is lost, use " + admin + relinkOIDC + " " + typed + ". If the whole login service is gone, give an owner a temporary password: they can change the app's sign-in settings"},
		{account.ErrNoUsableMethod, "no_usable_method", "the app's sign-in settings leave " + user + " no way in; switch the password sign-in on first, or put the key file back if it is missing"},
		{account.ErrSecondFactorUnusable, "second_factor_unusable", "the second factor of " + user + " is locked or cannot be read; add --reset-second-factor"},
		{account.ErrResetLeavesEnrolment, "reset_leaves_no_way_in", noFactor},
		{account.ErrOwnerNeedsBreakGlass, "owner_needs_break_glass", password},
		{account.ErrKeyLabelTaken, "label_taken", user + " has a key with this label already; choose another one"},
		{account.ErrNoRights, "no_rights", "say what the key may do, with --right for each: " + h.keyRights()},
		{account.ErrUnknownRight, "unknown_right", "the app has no such right; a key can have " + h.keyRights()},
		{errNoOwner, "not_an_owner", user + " is no owner who is switched on; a key made on the server belongs to an owner"},
		{errNoAddress, "no_address_setting", "this app does not keep its address in its settings"},
		{errNoKey, "no_key_file", "this app has no key file"},
		{ErrKeyThere, "key_there", "the app has its key file, so it needs no new one"},
		{account.ErrRulesInvalid, "rules_refuse", "the app's sign-in settings do not go with this address"},
		{errManaging, "right_not_allowed", "a key made on the server cannot manage people or keys; it can have " + h.keyRights()},
	} {
		if errors.Is(err, w.err) {
			return w.code, w.say
		}
	}
	if errors.Is(err, account.ErrNotFound) {
		return missing(req, u != nil, user, admin, typed)
	}
	if e, ok := errors.AsType[*account.TextError](err); ok && e.Field == account.TextFieldLabel {
		return "label_invalid", "give the key a label of 1 to 128 characters, with --label"
	}
	if _, ok := errors.AsType[*account.UsernameError](err); ok {
		return "username_invalid", "this is no user name"
	}
	if bad, ok := errors.AsType[errcode.FieldErrors](err); ok {
		if slices.ContainsFunc(bad, func(f errcode.Field) bool { return f.Code == errcode.FieldRange }) {
			return "too_many_names", "the app has as many further names as it can have, and the old address would be one more; open the app by its number and remove one on its page Sign-in"
		}
		return "address_invalid", "an address is https:// and a name, with its port if it has one, as in https://notes.example.org; a number or localhost is none"
	}
	if e, ok := errors.AsType[*account.PolicyError](err); ok {
		return e.Reason, "the app's rules refuse it"
	}
	return codeFailed, "the command failed; the server's log names the kind of error"
}

// missing says what is not there: the user, or what the command takes from
// them.
func missing(req *request, found bool, user, admin, typed string) (code, say string) {
	switch {
	case !found && req.User == "":
		return "no_owner", "the app has no owner yet; use " + admin + setupToken
	case !found:
		return "user_not_found", "there is no user " + user
	case req.Verb == relinkOIDC:
		return "not_linked", user + " is not linked to a login service; use " + admin + temporaryPassword + " " + typed
	}
	return "no_second_factor", user + " has no authenticator app and no recovery code"
}

// typable is user as a command line takes it: an address as it is, and any
// other name in quotes behind the mark that ends the flags.
func typable(user string) string {
	if strings.Trim(user, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._+-") == "" && !strings.HasPrefix(user, "-") {
		return user
	}
	return "-- '" + strings.ReplaceAll(user, "'", `'\''`) + "'"
}
