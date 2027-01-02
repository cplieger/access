package accessadmin

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

const (
	codeFailed      = "internal_error"
	codeUnavailable = "accounts_unavailable"
	codeSaved       = "not_in_force"
)

// words is the code of err, a refusal of req, and the sentence that says what
// to do. u is the user as before the command, nil when there is none.
func (h *handler) words(req *request, u *access.User, err error) (code, say string) {
	if saved(err) {
		return codeSaved, "the new setting is saved, but the running app still uses the old one; start the app again"
	}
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
		{errNoReach, "no_reach_settings", "this app does not keep its proxies in its settings"},
		{errNoKey, "no_key_file", "this app has no key file"},
		{ErrKeyGone, "key_file_gone", "the app still has its key, but the file at " + keyPlace(err) + " is missing, damaged, another one, or one that the app may not read. Do not stop or restart the app: its key would be lost. Put the app's own key file back first, from a backup or from where it went. Then run new-key again before you restart the app: the command answers key_there once the right file is back. If you have no copy, get ready while the app still runs: look for the passwords and tokens that you entered in the app, and let everybody with an authenticator app, you too, add a passkey. Passkeys need the app to have an address with a name. Without one, give those people a temporary password with --reset-second-factor afterwards. Then stop the app, move a wrong file away, start the app and run new-key again"},
		{ErrKeyThere, "key_there", "the app has a key file, or had one when it started. If it is the right key file, the app uses it from its next start and needs no new one. If the app may not read the file, give the file to the system user that runs the app, with the mode 0600. If the file is damaged or belongs to another installation, and you have no good copy, stop the app, move the file away, start the app and run new-key again"},
		{account.ErrRulesInvalid, "rules_refuse", "the app's sign-in settings do not go with this address"},
	} {
		if errors.Is(err, w.err) {
			return w.code, w.say
		}
	}
	if errors.Is(err, account.ErrNotFound) || errors.Is(err, account.ErrNotSetUp) {
		return missing(req, u != nil, user, admin, typed)
	}
	if e, ok := errors.AsType[*account.TextError](err); ok && e.Field == account.TextFieldLabel {
		return "label_invalid", "give the key a label of 1 to 128 characters, with --label"
	}
	if _, ok := errors.AsType[*account.UsernameError](err); ok {
		return "username_invalid", "the user name is not valid"
	}
	if bad, ok := errors.AsType[errcode.FieldErrors](err); ok {
		return h.refusedFields(bad, err)
	}
	if e, ok := errors.AsType[*account.PolicyError](err); ok {
		return e.Reason, "the app's rules do not allow this change"
	}
	if req.Verb == setAddress || req.Verb == resetReach { // each saves first, and a step after it can fail
		return codeFailed, "the command failed; the server's log names the kind of error. The change may be saved all the same, and would then count from the app's next start. So start the app again before you repeat the command."
	}
	return codeFailed, "the command failed; the server's log names the kind of error"
}

// refusedFields says what is wrong with an address or, for a proxyError, with a proxy.
func (h *handler) refusedFields(bad errcode.FieldErrors, err error) (code, say string) {
	has := func(c errcode.Code) bool {
		return slices.ContainsFunc(bad, func(f errcode.Field) bool { return f.Code == c })
	}
	_, proxy := errors.AsType[*proxyError](err)
	switch {
	case proxy && has(errcode.FieldPattern):
		return "proxy_invalid", "write the proxy as an IP address or a network, as in 172.20.0.5 or 172.20.0.0/24; a network that covers every address does not work here"
	case proxy && has(errcode.FieldRange):
		return "too_many_proxies", "the app trusts as many proxies as it can have; remove a proxy on its settings page. " + h.back()
	case proxy && has("reach_addresses_unread"):
		return "addresses_unread", "the app cannot read the addresses of its own machine at the moment, so it cannot judge a proxy; run the command again"
	case proxy:
		return "proxy_refused", fmt.Sprintf("the app does not take this proxy: %v", bad)
	case has(errcode.FieldRange):
		return "too_many_names", "the app has as many further names as it can have, and the old address would be one more; open the app by its IP address and remove a name on its page Sign-in"
	}
	return "address_invalid", "write the app's address as https:// and a name, with the port if there is one, as in https://notes.example.org; an IP address or localhost does not work here"
}

// saved reports whether err says that its change is on the disk, as [Config] has it.
func saved(err error) bool {
	e, ok := errors.AsType[interface {
		error
		Saved() bool
	}](err)
	return ok && e.Saved()
}

// proxyError is why the app does not take a proxy.
type proxyError struct{ err error }

func (e *proxyError) Error() string { return "accessadmin: the proxy: " + e.err.Error() }
func (e *proxyError) Unwrap() error { return e.err }

// warning is what the app warns of with a new proxy, by the codes of storewire's reachapi.
func (h *handler) warning(c errcode.Code) string {
	switch c {
	case "reach_gateway_trusted":
		return "This is an address of the machine itself or of its gateway. It is right only for a proxy that runs on the machine and not in a container. Whoever reaches the app through it can claim any address, and whoever opens the app from it without the proxy is refused. " + h.back()
	case "reach_network_trusted":
		return "This is a whole network, and every device in it can claim any address. " + h.back() + " Then name the address of the proxy alone, if it keeps one."
	}
	return "The app warns: " + string(c) + "."
}

func (h *handler) back() string {
	return "To begin anew, use " + h.cfg.Program + " admin " + resetReach + ", which forgets every other proxy, the certificate of another program and the names for monitoring too."
}

// keyPlace is where the key file belongs, as far as err says it.
func keyPlace(err error) string {
	if e, ok := errors.AsType[*KeyGoneError](err); ok {
		return e.File
	}
	return "its place"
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
