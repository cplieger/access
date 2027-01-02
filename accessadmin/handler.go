package accessadmin

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/ownersock"
)

// Config configures a [Handler].
type Config struct {
	// Accounts answers the account service, or nil while the accounts are not
	// open. It is asked at each command.
	Accounts func() *account.Service
	// SetAddress saves the address people open the app by, empty for none, and
	// answers what that takes from them: accesswire/signin's Set.SetAddress. A
	// text that is no address is an errcode.FieldErrors. Nil is an app whose
	// address is no setting of its own.
	SetAddress func(ctx context.Context, address string) (account.RulesImpact, error)
	// AddProxy trusts one more proxy in front of the app, for set-address with --proxy, and
	// answers the codes of what it warns of. ResetReach forgets every proxy, the certificate
	// of another program and the names for monitoring. They are AddProxy and Reset of
	// storewire's reachapi.Section. Nil is an app without this section.
	//
	// An error of these three and of SetAddress that has a method Saved() bool, which answers
	// true, says that the change is on the disk and the app goes on without it until its next
	// start.
	AddProxy   func(ctx context.Context, proxy string) (warns []errcode.Code, err error)
	ResetReach func(ctx context.Context) error
	// NewKey settles the key that the app goes on with after one was lost, and answers
	// how many stored values may no longer open, the accounts' own included. It counts before it
	// does, so data it cannot read is an error and no key. It makes a file where none is,
	// and takes one from before a change of the key where that is there. It never replaces one:
	// where the right file is there, or one of another installation, or another call was faster,
	// it answers [ErrKeyThere]. The app goes by the key from its next start. Nil is an app that keeps nothing sealed.
	NewKey func(ctx context.Context) (sealed int, err error)
	// Logger receives one line per command; nil is slog.Default().
	Logger *slog.Logger
	// Program is the program's name in the texts, as [Command.Program].
	Program string
}

// channel names the socket in the security log, as who did it.
const channel = "admin-socket"

const maxBody = 16 << 10

// Handler answers the commands at [Path] on an admin socket. It refuses a
// request whose connection ownersock did not check: serve it on a listener of
// ownersock.Listen, with ownersock.ConnContext as the server's ConnContext.
// It panics on a nil Config.Accounts.
func Handler(cfg Config) http.Handler {
	if cfg.Accounts == nil {
		panic("accessadmin: Handler: nil Config.Accounts")
	}
	return &handler{cfg: cfg}
}

type handler struct{ cfg Config }

func (h *handler) log() *slog.Logger {
	if h.cfg.Logger != nil {
		return h.cfg.Logger
	}
	return slog.Default()
}

// done is what a command did: what it says, the secret it made, and whom and
// which key its log line names.
type done struct {
	user   *access.User // as before the command; nil for none
	say    string
	kept   string // what stands although the command was refused
	proxy  bool   // a proxy is trusted
	secret masked.Secret
	key    int64
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	uid, checked := ownersock.Peer(r.Context())
	if !checked {
		h.log().WarnContext(r.Context(), "access.admin.unchecked")
		write(w, http.StatusForbidden, &answer{Code: "peer_unverified", Say: "this socket answers only connections it has checked"})
		return
	}
	var req request
	if !read(w, r, &req) {
		h.log().InfoContext(r.Context(), "access.admin.refused", "peer_uid", uid, "code", "bad_request")
		write(w, http.StatusBadRequest, &answer{Code: "bad_request", Say: "the server does not know this command; use the program of its own version"})
		return
	}
	d, err := h.run(r.Context(), &req)
	attrs := []any{"command", listed(req.Verb), "peer_uid", uid}
	if d.user != nil {
		attrs = append(attrs, "user_id", d.user.ID, "username", d.user.Username)
	}
	if d.key != 0 {
		attrs = append(attrs, "api_key_id", d.key)
	}
	if d.proxy {
		attrs = append(attrs, "proxy_trusted", true)
	}
	if err == nil {
		h.log().InfoContext(r.Context(), "access.admin.done", attrs...)
		write(w, http.StatusOK, &answer{Say: d.say, Secret: d.secret.Reveal()})
		return
	}
	code, say := h.words(&req, d.user, err)
	if code == codeFailed || code == codeUnavailable || code == codeSaved {
		h.log().ErrorContext(r.Context(), "access.admin.failed", append(attrs, "code", code, "error_type", errclass.Of(err))...)
	} else {
		h.log().InfoContext(r.Context(), "access.admin.refused", append(attrs, "code", code)...)
	}
	if d.kept != "" {
		say = strings.TrimSuffix(say, ".") + "." + d.kept
	}
	write(w, http.StatusConflict, &answer{Code: code, Say: say})
}

// read reads one command into req, and reports whether it is one.
func read(w http.ResponseWriter, r *http.Request, req *request) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if r.Method != http.MethodPost || dec.Decode(req) != nil || req.check() != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

func write(w http.ResponseWriter, status int, a *answer) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(a) //nolint:gosec // G117: the one answer that hands the secret over
}

var (
	errNotOpen    = errors.New("accessadmin: the accounts are not open")
	errSetUpFirst = errors.New("accessadmin: nobody has set the app up")
	errNoAddress  = errors.New("accessadmin: Config.SetAddress is nil")
	errNoReach    = errors.New("accessadmin: Config.AddProxy or Config.ResetReach is nil")
	errNoKey      = errors.New("accessadmin: Config.NewKey is nil")
)

// ErrKeyThere is what Config.NewKey answers while a key file is there that it neither takes
// nor replaces.
var ErrKeyThere = errors.New("accessadmin: the key file is there")

func (h *handler) run(ctx context.Context, req *request) (done, error) {
	switch req.Verb { // the accounts may wait for these two
	case newKey:
		return h.key(ctx)
	case resetReach:
		return h.forget(ctx)
	}
	s := h.cfg.Accounts()
	if s == nil {
		return done{}, errNotOpen
	}
	host := account.OutOfBand(channel)
	if req.Verb == setupToken {
		token, err := s.IssueSetupToken(ctx, host, 0)
		return done{secret: token, say: "Type this code on the first page of the app. It works for one day, and every earlier code has ended."}, err
	}
	if req.Verb == setAddress {
		return h.move(ctx, req.Address, req.Proxy)
	}
	u, err := s.FindUser(ctx, host, req.User)
	if err != nil {
		return done{}, err
	}
	d := done{user: u}
	if !u.Enabled && (req.Verb == temporaryPassword || req.Verb == relinkOIDC) {
		if st, stateErr := s.State(ctx, account.Client{}); stateErr != nil || st.SetupRequired {
			return d, cmp.Or(stateErr, errSetUpFirst)
		}
	}
	options := account.TemporaryPasswordOptions{KeepKeys: req.KeepKeys, ResetSecondFactor: req.ResetSecondFactor}
	var iss account.IssuedTemporaryPassword
	switch req.Verb {
	case temporaryPassword:
		iss, err = s.SetTemporaryPassword(ctx, host, u.ID, options)
	case relinkOIDC:
		iss, err = s.AdminRelinkOIDC(ctx, host, u.ID, options)
	case resetSecondFactor:
		d.say = fmt.Sprintf("The authenticator app and the recovery code of %[1]s are gone, and %[1]s is signed out everywhere. The password and the passkeys stay.", u.Username)
		return d, s.ResetSecondFactor(ctx, host, u.ID)
	default:
		return makeKey(ctx, s, u, req)
	}
	d.secret, d.say = iss.Password, issued(u, &iss, req)
	return d, err
}

// move saves the app's address, the proxy in front of it first when there is one, and says
// what it took from people.
func (h *handler) move(ctx context.Context, to, proxy string) (done, error) {
	if h.cfg.SetAddress == nil {
		return done{}, errNoAddress
	}
	trusts, err := h.trust(ctx, proxy)
	if err != nil {
		return done{kept: trusts}, err
	}
	say := "The app's address is " + to + " now. Open it there."
	if to == noAddress {
		to, say = "", "The app has no address now, so no passkey works and no link goes out by mail. Open it by its number in your network."
	}
	takes, err := h.cfg.SetAddress(ctx, to)
	var took string
	if takes.Passkeys > 0 {
		took = fmt.Sprintf(" Passkeys that belong to the old address and do not work any more: %d.", takes.Passkeys)
	}
	if takes.LockedOut > 0 {
		took += fmt.Sprintf(" People who have no way to sign in left: %d. Give each of them a temporary password.", takes.LockedOut)
	}
	return done{say: say + took + " If it had another address before, the app still answers to that one." + trusts, kept: took + trusts, proxy: trusts != ""}, err
}

// trust adds the proxy and says so, with what the app warns of. No proxy is no word. Beside
// an error it has the warnings alone: such a proxy may be saved all the same.
func (h *handler) trust(ctx context.Context, proxy string) (say string, err error) {
	if proxy == "" {
		return "", nil
	}
	if h.cfg.AddProxy == nil {
		return "", errNoReach
	}
	warns, err := h.cfg.AddProxy(ctx, proxy)
	says := []string{""}
	for _, w := range warns {
		says = append(says, h.warning(w))
	}
	if err != nil {
		return strings.Join(says, " "), &proxyError{err}
	}
	says[0] = " The app trusts the proxy " + proxy + " now."
	return strings.Join(says, " "), nil
}

// forget empties the section with the proxies, for an app that nobody can open because of it.
func (h *handler) forget(ctx context.Context) (done, error) {
	if h.cfg.ResetReach == nil {
		return done{}, errNoReach
	}
	return done{say: "The app trusts no proxy any more, and it has no certificate of another program and no names for monitoring. It answers by its number, at its HTTPS port: open it there from a device that reaches this port."}, h.cfg.ResetReach(ctx)
}

// key settles the key and says what people have to do after it.
func (h *handler) key(ctx context.Context) (done, error) {
	if h.cfg.NewKey == nil {
		return done{}, errNoKey
	}
	sealed, err := h.cfg.NewKey(ctx)
	say := "The app goes by the key file that is there now. Start it again before you do anything else."
	if sealed > 0 {
		say += fmt.Sprintf(" Stored values that may no longer open: %d at most. After the start, enter again the passwords and tokens that the app asks for.", sealed)
	}
	admin := h.cfg.Program + " admin "
	return done{say: say + " Whoever finds that their authenticator app no longer works signs in with a passkey and removes the app before they set up a new one, or signs in once with their recovery code and sets it up there. For somebody who has neither, an owner too, use " + admin + temporaryPassword + " --reset-second-factor --keep-keys <user>. If the lost key file turns up after all, keep it: the app's guide says how it helps."}, err
}

// issued says what to do with a temporary password.
func issued(u *access.User, iss *account.IssuedTemporaryPassword, req *request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Give this password to %s, in person or by phone. It works once, until %s", u.Username, iss.ExpiresAt.Local().Format("2 January 2006, 15:04 MST"))
	if iss.HTTPSOrigin != "" {
		b.WriteString(", at " + iss.HTTPSOrigin)
	}
	b.WriteString(".")
	switch {
	case iss.Dormant:
		b.WriteString(" The ordinary sign-in refuses it. They start at the app's page for joining an account to the login service again, sign in at the service, and then enter it there.")
	case req.ResetSecondFactor:
		b.WriteString(" They then choose how they sign in from then on.")
	default:
		b.WriteString(" They then choose how they sign in from then on. A second factor they have is asked too: if it is lost, run the command again with --reset-second-factor.")
	}
	switch n := iss.KeysEnded; {
	case n == 1:
		b.WriteString(" Their API key has ended: the program that used it needs a new one. With --keep-keys it would have stayed.")
	case n > 1:
		fmt.Fprintf(&b, " Their %d API keys have ended: the programs that used them need new ones. With --keep-keys they would have stayed.", n)
	}
	if !u.Enabled {
		b.WriteString(" The account is switched off: the password works once somebody who manages users has switched it on.")
	}
	return b.String()
}

// managing are the rights a key made on the server never has: it is there for
// work, and people and keys are managed by people.
var managing = []string{access.RightUsers, access.RightAPIKeys}

var (
	errNoOwner  = errors.New("accessadmin: the user is no owner")
	errManaging = errors.New("accessadmin: a right to manage people or keys")
)

func makeKey(ctx context.Context, s *account.Service, u *access.User, req *request) (done, error) {
	d := done{user: u}
	switch {
	case !u.Owner || !u.Enabled:
		return d, errNoOwner
	case slices.ContainsFunc(req.Rights, func(r string) bool { return slices.Contains(managing, r) }):
		return d, errManaging
	}
	made, err := s.CreateAPIKey(ctx, account.OutOfBand(channel), u.ID, account.NewKey{Label: req.Label, Rights: req.Rights})
	d.secret, d.key = made.Plaintext, made.Key.ID
	d.say = "An API key of " + u.Username + " that may: " + strings.Join(req.Rights, ", ") + ". It is shown only here."
	return d, err
}

// keyRights are the rights a key made here can have.
func (h *handler) keyRights() string {
	var names []string
	if s := h.cfg.Accounts(); s != nil {
		for _, r := range s.Rights() {
			if !slices.Contains(managing, r.Name) {
				names = append(names, r.Name)
			}
		}
	}
	return strings.Join(names, ", ")
}
