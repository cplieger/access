package account_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
)

// opClass is the principal an operation admits: the class of the accesshttp
// route that calls it.
type opClass int

const (
	classPublic opClass = iota // takes no principal
	classSession
	classRecentAuth
	classKey         // an API key alone, whatever it may do
	classAdminScope  // key_scope with the right users
	classOwnKeys     // key_scope with the right api_keys
	classManageUsers // key_permission with the right users
	classCreateKeys  // key_permission with the right api_keys
	classSignIn      // key_permission with the right sign_in
	classOutOfBand   // takes an Actor, and admits only an out-of-band one
)

// opTransport is an operation's answer to a plain request.
type opTransport int

const (
	transportUnset opTransport = iota
	plainAllowed               // State, Logout and the operations with no transport
	plainRefused               // access.ErrHTTPSRequired before anything else
)

// opWorld is one Service over a faultStore, with an IdP, an admin root and
// a user without users alice, each holding goodPassword and one passkey.
type opWorld struct {
	*oidcFixture
	fs    *faultStore
	root  *access.User
	alice *access.User
	devs  map[int64]*accesstest.PasskeyDevice
	seq   atomic.Int64
	// client is the Client every call is made from; a prep arranges its
	// records from localClient.
	client account.Client
	sealer *sealed.Sealer // Config.TOTP.Sealer
	post   post           // Config.Mailer
	// census makes an out-of-band operation's Actor As(p) for every p,
	// the zero principal included.
	census bool
}

// worldOptions shape an opWorld.
type worldOptions struct {
	policy  account.Policy          // the Service's Policy; RightsPolicy when nil
	rules   func(*account.Rules)    // edits the world's rules
	limiter func(*ratelimit.Config) // edits the permissive limits
	hooks   account.Hooks           // the Service's test hooks
	now     func() time.Time        // the Service's clock; the real one when nil
	edit    func(*account.Config)   // edits the Config last
	empty   bool                    // no user stored
}

func newOpWorld(t *testing.T, o worldOptions) *opWorld {
	t.Helper()
	w := &opWorld{fs: newFaultStore(), devs: map[int64]*accesstest.PasskeyDevice{}, client: localClient, sealer: sealed.NewEphemeral()}
	rules := func() account.Rules {
		r := keyRules()
		r.SetupTokenRequired = tokenless
		r.Provisioning = account.Provisioning{Enabled: true, Rights: userRights}
		r.Registration, r.RegistrationRights = account.RegistrationOpen, plainRights
		r.Mail, r.HTTPSOrigin = true, testHTTPSOrigin
		if o.rules != nil {
			o.rules(&r)
		}
		return r
	}
	opts := options{store: w.fs, rules: rules, hooks: o.hooks, edit: func(c *account.Config) {
		c.TOTP, c.Mailer = account.TOTPConfig{Sealer: w.sealer, Issuer: testIssuer}, &w.post
		if o.policy != nil {
			c.Policy = o.policy
		}
		if o.now != nil {
			c.Now = o.now
		}
		if o.edit != nil {
			o.edit(c)
		}
	}}
	w.oidcFixture = newOIDCFixture(t, rigFor(t, "op-subject"), pwOptions{options: opts, limiter: o.limiter})
	if o.empty {
		return w
	}
	w.root = passwordUser(t, w.mem, w.hasher, "root@home", goodPassword)
	w.root.Rights, w.root.Owner = adminRights, true
	if err := w.mem.UpdateUser(t.Context(), w.root); err != nil {
		t.Fatalf("UpdateUser(root): %v", err)
	}
	w.alice = passwordUser(t, w.mem, w.hasher, "alice@home", goodPassword)
	for _, u := range []*access.User{w.root, w.alice} {
		dev := accesstest.NewPasskeyDevice(t)
		w.enrol(t, u, dev)
		w.devs[u.ID] = dev
	}
	return w
}

// actor is the Actor an out-of-band operation is called with: As(p) under
// census or for a principal that names someone, else OutOfBand("socket").
func (w *opWorld) actor(p access.Principal) account.Actor {
	if w.census || p.User != nil || p.Method != "" {
		return account.As(p)
	}
	return account.OutOfBand("socket")
}

// name is a username no earlier call of this world used.
func (w *opWorld) name(prefix string) string { return fmt.Sprintf("%s%d@home", prefix, w.seq.Add(1)) }

// recent is a full session of u signed in now.
func (w *opWorld) recent(t *testing.T, u *access.User) access.Principal {
	t.Helper()
	return w.sessionPrincipal(t, u, time.Now())
}

// actorFor is the principal an operation of class is called with when the
// test does not vary it: a recent session of root; the zero principal for a
// public or out-of-band operation.
func (w *opWorld) actorFor(t *testing.T, class opClass) access.Principal {
	t.Helper()
	switch class {
	case classPublic, classOutOfBand:
		return access.Principal{}
	case classKey:
		return w.keyPrincipal(t, w.root, "read")
	default:
		return w.recent(t, w.root)
	}
}

// owner is p's user as stored, or root when p names none the store holds.
func (w *opWorld) owner(t *testing.T, p access.Principal) *access.User {
	t.Helper()
	if p.User != nil {
		if u, found, err := w.mem.UserByID(t.Context(), p.User.ID); err == nil && found {
			return u
		}
	}
	return storedUser(t, w.mem, w.root.ID)
}

// user stores a fresh a plain user holding goodPassword and returns it.
func (w *opWorld) user(t *testing.T) *access.User {
	t.Helper()
	return passwordUser(t, w.mem, w.hasher, w.name("user"), goodPassword)
}

// storedKey stores a key of u carrying rights, issuing nothing, and
// returns it.
func (w *opWorld) storedKey(t *testing.T, u *access.User, rights ...string) access.Key {
	t.Helper()
	_, k := w.keyPrincipalFor(t, nil, u, time.Time{}, nil, rights...)
	return k
}

// storedPasskey stores a spare passkey of u under the fixture's RP and
// returns its ID.
func (w *opWorld) storedPasskey(t *testing.T, u *access.User) int64 {
	t.Helper()
	cred := &access.PasskeyCredential{
		UserID: u.ID, CredentialID: []byte(w.name("credential-")), PublicKey: []byte("public-key"),
		RPID: rpID, Name: "spare", CreatedAt: time.Now(),
	}
	if err := w.mem.CreatePasskey(t.Context(), cred); err != nil {
		t.Fatalf("CreatePasskey: %v", err)
	}
	return cred.ID
}

// otherSessions are u's stored session IDs other than except, sorted.
func (w *opWorld) otherSessions(t *testing.T, u *access.User, except string) []string {
	t.Helper()
	return slices.DeleteFunc(sessionIDsOf(t, w.fixture, u.ID), func(id string) bool { return id == except })
}

// pendingTicket gives alice a TOTP record and answers her pending sign-in
// from w.client, or from localClient where w.client's step 1 is refused,
// with the record's secret.
func (w *opWorld) pendingTicket(t *testing.T) (masked.Secret, []byte) {
	t.Helper()
	secret := sealTOTP(t, w.mem, w.sealer, w.alice)
	for _, c := range []account.Client{w.client, localClient} {
		out, err := w.step1(t.Context(), c, "alice@home", goodPassword)
		if err == nil && out.Pending != nil {
			return out.Pending.Ticket, secret
		}
	}
	t.Fatal("alice's step 1 answered no pending sign-in")
	return masked.Secret{}, nil
}

// secondPasskey begins alice's passkey second step from localClient and
// answers its ceremony and her device's assertion.
func (w *opWorld) secondPasskey(t *testing.T) (account.PendingCeremony, []byte) {
	t.Helper()
	sealTOTP(t, w.mem, w.sealer, w.alice)
	out, err := w.step1(t.Context(), localClient, "alice@home", goodPassword)
	if err != nil || out.Pending == nil {
		t.Fatalf("alice's step 1 = %v, want a pending sign-in", err)
	}
	pc, err := w.svc.SecondFactorPasskeyBegin(t.Context(), localClient, out.Pending.Ticket)
	if err != nil {
		t.Fatalf("SecondFactorPasskeyBegin: %v", err)
	}
	return pc, w.devs[w.alice.ID].Assert(pc.Options)
}

// recoveryTicket gives alice a TOTP record and a recovery code, and
// answers her pending sign-in from localClient with that code.
func (w *opWorld) recoveryTicket(t *testing.T) (masked.Secret, string) {
	t.Helper()
	sealTOTP(t, w.mem, w.sealer, w.alice)
	const code = "7K3M9QW2XZ8R4T6V"
	if err := w.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: w.alice.ID, Hash: seedHash(t, w.hasher, code)}); err != nil {
		t.Fatalf("SetRecoveryCode: %v", err)
	}
	out, err := w.step1(t.Context(), localClient, "alice@home", goodPassword)
	if err != nil || out.Pending == nil {
		t.Fatalf("alice's step 1 = %v, want a pending sign-in", err)
	}
	return out.Pending.Ticket, code
}

// recoveredTicket is alice's NextEnrol ticket after her recovery code
// matched, from localClient.
func (w *opWorld) recoveredTicket(t *testing.T) masked.Secret {
	t.Helper()
	ticket, code := w.recoveryTicket(t)
	out, err := w.svc.SignInWithRecoveryCode(t.Context(), localClient, ticket, code)
	if err != nil || out.Pending == nil {
		t.Fatalf("SignInWithRecoveryCode = %v, want a recovered enrolment", err)
	}
	return out.Pending.Ticket
}

// setCredentialTicket issues alice a temporary password out of band and
// answers her NextSetCredential ticket, from c when its step 1 answers one,
// else from localClient.
func (w *opWorld) setCredentialTicket(t *testing.T, c account.Client) masked.Secret {
	t.Helper()
	issued, err := w.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("socket"), w.alice.ID, account.TemporaryPasswordOptions{ResetSecondFactor: true})
	if err != nil {
		t.Fatalf("SetTemporaryPassword = %v", err)
	}
	for _, c := range []account.Client{c, localClient} {
		out, err := w.step1(t.Context(), c, "alice@home", issued.Password.Reveal())
		if err == nil && out.Pending != nil {
			return out.Pending.Ticket
		}
	}
	t.Fatal("alice's temporary password answered no pending sign-in")
	return masked.Secret{}
}

// passwordLink is the secret of a link for a new password that alice was sent.
func (w *opWorld) passwordLink(t *testing.T) masked.Secret {
	t.Helper()
	w.alice.ConfirmedAt = time.Now()
	secret, rec := access.NewOneTimeToken(access.PurposePasswordLink, time.Hour, time.Now())
	rec.Username, rec.UserID, rec.Generation = w.alice.Username, w.alice.ID, w.alice.RecoveryGeneration
	if err := errors.Join(w.mem.UpdateUser(t.Context(), w.alice), w.mem.CreateOneTimeToken(t.Context(), rec)); err != nil {
		t.Fatal(err)
	}
	return secret
}

// recoveryEvents are a recovered enrolment's finish's entries before the
// factor it binds, by alice in the session in made, ended being the
// sessions she held before it (sorted).
func recoveryEvents(alice int64, in account.SignedIn, ended []string) []account.Event {
	actor := account.EventActor{UserID: alice, SessionID: in.Session.ID}
	evs := []account.Event{
		{Kind: account.EventTOTPRemoved, UserID: alice, Actor: actor},
		{Kind: account.EventRecoveryCodeUsed, UserID: alice, Actor: actor},
	}
	if len(ended) > 0 {
		evs = append(evs, account.Event{Kind: account.EventUserSessionsRevoked, UserID: alice, SessionIDs: ended, Actor: actor})
	}
	return evs
}

// opCall is one arranged call: run makes it, and want, read after it
// returned, is every event it must emit, in order, compared on everything
// but At. A call that asks the Policy names the actor and the target user
// (0 for none) its decisions carry.
type opCall struct {
	run    func(ctx context.Context) error
	want   func() []account.Event
	actor  account.EventActor
	target int64
}

// operation is one exported operation of Service that reads or writes the
// store, or could. prep arranges a call made by p, from w.client, and
// arranges any record the call needs; a call made by a principal the
// operation refuses still compiles to that refusal.
type operation struct {
	prep  func(t *testing.T, w *opWorld, p access.Principal) opCall
	rules func(*account.Rules) // edits the world's rules for this call
	// refused is the answer when the Policy refuses one of asks;
	// ErrPolicyRefused when nil.
	refused   error
	name      string
	asks      []account.Operation // the Policy operations the call asks, in order
	class     opClass
	transport opTransport
	empty     bool // the call needs a store with no user
	readOnly  bool // the call writes nothing, or only that a session was used
	ownerOnly bool // only an owner principal passes the Policy
	manages   bool // only one with access.RightUsers does
	step      bool // the call reads a pending sign-in's ticket
}

// actorOf is the EventActor of an event p's call emits.
func actorOf(p access.Principal) account.EventActor {
	a := account.EventActor{SessionID: p.SessionID, KeyID: p.KeyID}
	if p.User != nil {
		a.UserID = p.User.ID
	}
	return a
}

// none is an opCall's want for a call that emits nothing.
func none() []account.Event { return nil }

// events is a fixed want.
func events(evs ...account.Event) func() []account.Event {
	return func() []account.Event { return evs }
}

// finishWith begins a ceremony with p and, when p is refused at the begin,
// with the default principal of class, so a finish made by p reaches the
// finish's own checks.
func finishWith(t *testing.T, w *opWorld, class opClass, p access.Principal, begin func(access.Principal) (account.PendingCeremony, error)) (access.Principal, account.PendingCeremony) {
	t.Helper()
	if pc, err := begin(p); err == nil {
		return p, pc
	}
	q := w.actorFor(t, class)
	pc, err := begin(q)
	if err != nil {
		t.Fatalf("begin with the default principal = %v", err)
	}
	return q, pc
}

// operations is every exported Service operation that reaches the store,
// with its class.
func operations() []operation {
	return slices.Concat(publicOperations(), sessionOperations(), recentOperations(), adminOperations())
}

func publicOperations() []operation {
	return []operation{
		{name: "State", class: classPublic, transport: plainAllowed, readOnly: true, prep: func(_ *testing.T, w *opWorld, _ access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.State(ctx, w.client); return err }, want: none}
		}},
		{name: "IssueSetupToken", class: classOutOfBand, transport: plainAllowed, empty: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			a := w.actor(p)
			return opCall{
				run:  func(ctx context.Context) error { _, err := w.svc.IssueSetupToken(ctx, a, 0); return err },
				want: events(account.Event{Kind: account.EventSetupTokenIssued, Actor: account.EventActor{OutOfBand: "socket"}}),
			}
		}},
		{name: "AccountsReset", class: classOutOfBand, transport: plainAllowed, empty: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			a, by := w.actor(p), account.EventActor{OutOfBand: "socket"}
			return opCall{
				run:  func(ctx context.Context) error { _, err := w.svc.AccountsReset(ctx, a, 0); return err },
				want: events(account.Event{Kind: account.EventAccountsReset, Actor: by}, account.Event{Kind: account.EventSetupTokenIssued, Actor: by}),
			}
		}},
		// Setup asks before the limiter and the breach lookup, then again
		// inside the Update that creates the owner.
		{name: "SetupWithPassword", class: classPublic, transport: plainRefused, empty: true, asks: []account.Operation{account.OpCreateUser, account.OpCreateUser}, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					in, err = completed(w.svc.SetupWithPassword(ctx, w.client, account.SetupPassword{Username: "owner@home", Password: masked.NewSecret(goodPassword)}))
					return err
				},
				want: func() []account.Event { return setupEvents(in, access.MethodPassword) },
			}
		}},
		{name: "RegisterPassword", class: classPublic, transport: plainRefused, asks: []account.Operation{account.OpCreateUser}, prep: func(_ *testing.T, w *opWorld, _ access.Principal) opCall {
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) error {
					out, err := w.svc.RegisterPassword(ctx, w.client, account.Registration{Username: w.name("newcomer"), Password: masked.NewSecret(goodPassword)})
					in = out.SignedIn
					return err
				},
				want: func() []account.Event { return registeredEvents(in, access.MethodPassword) },
			}
		}},
		{name: "RegisterPasskeyBegin", class: classPublic, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpCreateUser}, prep: func(_ *testing.T, w *opWorld, _ access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.RegisterPasskeyBegin(ctx, w.client, account.RegistrationPasskey{Username: w.name("newcomer")})
				return err
			}, want: none}
		}},
		{name: "RegisterPasskeyFinish", class: classPublic, transport: plainRefused, asks: []account.Operation{account.OpCreateUser}, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			pc, err := w.svc.RegisterPasskeyBegin(t.Context(), localClient, account.RegistrationPasskey{Username: w.name("newcomer")})
			if err != nil {
				t.Fatalf("RegisterPasskeyBegin = %v", err)
			}
			body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) error {
					out, err := w.svc.RegisterPasskeyFinish(ctx, w.client, pc.ID, bytes.NewReader(body))
					in = out.SignedIn
					return err
				},
				want: func() []account.Event { return registeredEvents(in, access.MethodPasskey) },
			}
		}},
		{name: "PasswordLogin", class: classPublic, transport: plainRefused, prep: func(_ *testing.T, w *opWorld, _ access.Principal) opCall {
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					in, err = w.login(ctx, w.client, "alice@home", goodPassword)
					return err
				},
				want: func() []account.Event { return []account.Event{signedIn(in, access.MethodPassword)} },
			}
		}},
		{name: "SignInWithCode", step: true, class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			ticket, secret := w.pendingTicket(t)
			var out account.LoginResult
			return opCall{
				run: func(ctx context.Context) (err error) {
					out, err = w.svc.SignInWithCode(ctx, w.client, ticket, codeNow(secret))
					return err
				},
				want: func() []account.Event { return []account.Event{signedIn(out.SignedIn, access.MethodPassword)} },
			}
		}},
		{name: "SecondFactorPasskeyBegin", step: true, class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			sealTOTP(t, w.mem, w.sealer, w.alice)
			out, err := w.step1(t.Context(), localClient, "alice@home", goodPassword)
			if err != nil || out.Pending == nil {
				t.Fatalf("alice's step 1 = %v, want a pending sign-in", err)
			}
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.SecondFactorPasskeyBegin(ctx, w.client, out.Pending.Ticket)
				return err
			}, want: none}
		}},
		{name: "SecondFactorPasskeyFinish", step: true, class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			pc, assertion := w.secondPasskey(t)
			var out account.LoginResult
			return opCall{
				run: func(ctx context.Context) (err error) {
					out, err = w.svc.SecondFactorPasskeyFinish(ctx, w.client, pc.ID, bytes.NewReader(assertion))
					return err
				},
				want: func() []account.Event { return []account.Event{signedIn(out.SignedIn, access.MethodPassword)} },
			}
		}},
		{name: "SignInWithRecoveryCode", step: true, class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			ticket, code := w.recoveryTicket(t)
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.SignInWithRecoveryCode(ctx, w.client, ticket, code)
				return err
			}, want: none}
		}},
		{name: "PendingTOTPBegin", step: true, class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			ticket := w.recoveredTicket(t)
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.PendingTOTPBegin(ctx, w.client, ticket)
				return err
			}, want: none}
		}},
		{name: "PendingTOTPFinish", step: true, class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			ticket := w.recoveredTicket(t)
			e, err := w.svc.PendingTOTPBegin(t.Context(), localClient, ticket)
			if err != nil {
				t.Fatalf("PendingTOTPBegin = %v", err)
			}
			code := codeNow(secretOf(t, account.TOTPEnrolment{Text: e.Text}))
			ended := sessionIDsOf(t, w.fixture, w.alice.ID)
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					var out account.EnrolmentResult
					out, err = w.svc.PendingTOTPFinish(ctx, w.client, ticket, code)
					in = out.SignedIn
					return err
				},
				want: func() []account.Event {
					actor := account.EventActor{UserID: w.alice.ID, SessionID: in.Session.ID}
					return append(recoveryEvents(w.alice.ID, in, ended),
						account.Event{Kind: account.EventTOTPAdded, UserID: w.alice.ID, Actor: actor},
						account.Event{Kind: account.EventRecoveryCodeIssued, UserID: w.alice.ID, Actor: actor},
						signedIn(in, access.MethodPassword))
				},
			}
		}},
		{name: "PendingPasskeyBegin", step: true, class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			ticket := w.recoveredTicket(t)
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.PendingPasskeyBegin(ctx, w.client, ticket)
				return err
			}, want: none}
		}},
		{name: "PendingPasskeyFinish", step: true, class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			pc, err := w.svc.PendingPasskeyBegin(t.Context(), localClient, w.recoveredTicket(t))
			if err != nil {
				t.Fatalf("PendingPasskeyBegin = %v", err)
			}
			body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
			ended := sessionIDsOf(t, w.fixture, w.alice.ID)
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					var out account.EnrolmentResult
					out, err = w.svc.PendingPasskeyFinish(ctx, w.client, pc.ID, bytes.NewReader(body))
					in = out.SignedIn
					return err
				},
				want: func() []account.Event {
					pks, _ := w.mem.PasskeysByUserID(t.Context(), w.alice.ID)
					var added int64
					for _, pk := range pks {
						added = max(added, pk.ID)
					}
					actor := account.EventActor{UserID: w.alice.ID, SessionID: in.Session.ID}
					return append(recoveryEvents(w.alice.ID, in, ended),
						account.Event{Kind: account.EventPasskeyAdded, UserID: w.alice.ID, PasskeyID: added, Actor: actor},
						signedIn(in, access.MethodPassword))
				},
			}
		}},
		{name: "OpenLink", class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			secret := w.passwordLink(t)
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.OpenLink(ctx, w.client, secret)
				return err
			}, want: none}
		}},
		{name: "SetCredentialPassword", step: true, class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			ticket := w.setCredentialTicket(t, w.client)
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.SetCredentialPassword(ctx, w.client, ticket, masked.NewSecret("a-password-of-alices-own-9"))
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventPasswordSet, UserID: w.alice.ID, Method: access.MethodPassword, Actor: account.EventActor{UserID: w.alice.ID}}}
				},
			}
		}},
		{name: "SetCredentialPasskeyBegin", step: true, class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			ticket := w.setCredentialTicket(t, w.client)
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.SetCredentialPasskeyBegin(ctx, w.client, ticket)
				return err
			}, want: none}
		}},
		{name: "SetCredentialPasskeyFinish", step: true, class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			pc, err := w.svc.SetCredentialPasskeyBegin(t.Context(), localClient, w.setCredentialTicket(t, localClient))
			if err != nil {
				t.Fatalf("SetCredentialPasskeyBegin = %v", err)
			}
			body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.SetCredentialPasskeyFinish(ctx, w.client, pc.ID, bytes.NewReader(body))
					return err
				},
				want: func() []account.Event {
					pks, _ := w.mem.PasskeysByUserID(t.Context(), w.alice.ID)
					var added int64
					for _, pk := range pks {
						added = max(added, pk.ID)
					}
					return []account.Event{{Kind: account.EventPasskeyAdded, UserID: w.alice.ID, PasskeyID: added, Actor: account.EventActor{UserID: w.alice.ID}}}
				},
			}
		}},
		{name: "PasskeyLoginBegin", class: classPublic, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, _ access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.PasskeyLoginBegin(ctx, w.client)
				return err
			}, want: none}
		}},
		{name: "PasskeyLoginFinish", class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			pc, err := w.svc.PasskeyLoginBegin(t.Context(), localClient)
			if err != nil {
				t.Fatalf("PasskeyLoginBegin = %v", err)
			}
			body := w.devs[w.alice.ID].Assert(pc.Options)
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					in, err = w.svc.PasskeyLoginFinish(ctx, w.client, pc.ID, bytes.NewReader(body))
					return err
				},
				want: func() []account.Event { return []account.Event{signedIn(in, access.MethodPasskey)} },
			}
		}},
		{name: "OIDCStart", class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			return opCall{run: func(context.Context) error {
				_, err := w.svc.OIDCStart(w.client, httptest.NewRecorder(), startRequest(t), "/home")
				return err
			}, want: none}
		}},
		{name: "OIDCStartRecover", class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			return opCall{run: func(context.Context) error {
				_, err := w.svc.OIDCStartRecover(w.client, httptest.NewRecorder(), startRequest(t))
				return err
			}, want: none}
		}},
		{name: "OIDCStartLink", class: classRecentAuth, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(context.Context) error {
				_, err := w.svc.OIDCStartLink(w.client, p, httptest.NewRecorder(), startRequest(t), "/settings")
				return err
			}, want: none}
		}},
		{name: "OIDCStartStepUp", class: classSession, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			if p.User != nil {
				if u, found, _ := w.mem.UserByID(t.Context(), p.User.ID); found && u.OIDC.IsZero() {
					linkIdentity(t, w.mem, u, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "step-up-" + u.Username})
				}
			}
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.OIDCStartStepUp(w.client, p, httptest.NewRecorder(), startRequest(t).WithContext(ctx), "/settings")
				return err
			}, want: none}
		}},
		{name: "OIDCFinish", class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			linkIdentity(t, w.mem, storedUser(t, w.mem, w.alice.ID), w.rig.identity())
			cb := w.signInFlow(t)
			var out account.OIDCOutcome
			return opCall{
				run: func(ctx context.Context) (err error) {
					out, _, err = w.svc.OIDCFinish(ctx, w.client, cb.p, httptest.NewRecorder(), cb.r, cb.query)
					return err
				},
				want: func() []account.Event { return []account.Event{signedIn(out.SignedIn, access.MethodOIDC)} },
			}
		}},
		// The invite's rights is asked before the limiter, then the consumed
		// invite's inside the Update.
		{name: "AcceptInvitePassword", class: classPublic, transport: plainRefused, asks: []account.Operation{account.OpCreateUser, account.OpCreateUser}, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			inv, err := w.svc.CreateInvite(t.Context(), w.recent(t, w.root), account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink)
			if err != nil {
				t.Fatalf("CreateInvite = %v", err)
			}
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					in, err = completed(w.svc.AcceptInvitePassword(ctx, w.client, account.AcceptInvite{Token: inv.Plaintext, Password: masked.NewSecret(goodPassword)}))
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventUserCreated, UserID: in.User.ID, Added: plainRights}, signedIn(in, access.MethodPassword)}
				},
			}
		}},
		{name: "AcceptInvitePasskeyBegin", class: classPublic, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpCreateUser}, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			inv, err := w.svc.CreateInvite(t.Context(), w.recent(t, w.root), account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink)
			if err != nil {
				t.Fatalf("CreateInvite = %v", err)
			}
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.AcceptInvitePasskeyBegin(ctx, w.client, inv.Plaintext)
				return err
			}, want: none}
		}},
		{name: "AcceptInvitePasskeyFinish", class: classPublic, transport: plainRefused, asks: []account.Operation{account.OpCreateUser, account.OpCreateUser}, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			inv, err := w.svc.CreateInvite(t.Context(), w.recent(t, w.root), account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink)
			if err != nil {
				t.Fatalf("CreateInvite = %v", err)
			}
			pc, err := w.svc.AcceptInvitePasskeyBegin(t.Context(), localClient, inv.Plaintext)
			if err != nil {
				t.Fatalf("AcceptInvitePasskeyBegin = %v", err)
			}
			body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					in, err = w.svc.AcceptInvitePasskeyFinish(ctx, w.client, pc.ID, bytes.NewReader(body))
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventUserCreated, UserID: in.User.ID, Added: plainRights}, signedIn(in, access.MethodPasskey)}
				},
			}
		}},
		{name: "AcceptInviteOIDCBegin", class: classPublic, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpCreateUser}, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			inv, err := w.svc.CreateInvite(t.Context(), w.recent(t, w.root), account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink)
			if err != nil {
				t.Fatalf("CreateInvite = %v", err)
			}
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.AcceptInviteOIDCBegin(ctx, w.client, httptest.NewRecorder(), startRequest(t), inv.Plaintext)
					return err
				},
				want: none,
			}
		}},
		{name: "OIDCStartConfirm", class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			pending := account.PendingCookie(t, w.svc, account.PendingState{Identity: access.OIDCIdentity{Issuer: oidcIssuer, Subject: w.name("confirm-")}})
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.OIDCStartConfirm(w.client, httptest.NewRecorder(), pendingRequest(ctx, pending), account.AttemptOf(w.svc, pending))
					return err
				},
				want: none,
			}
		}},
		{name: "PendingOIDC", class: classPublic, transport: plainRefused, readOnly: true, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			pending := pendingOf(t, w.svc, access.OIDCIdentity{Issuer: oidcIssuer, Subject: w.name("pending-")})
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.PendingOIDC(w.client, pendingRequest(ctx, pending))
					return err
				},
				want: none,
			}
		}},
		{name: "CreatePendingOIDC", class: classPublic, transport: plainRefused, asks: []account.Operation{account.OpCreateUser}, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			pending := account.PendingCookie(t, w.svc, account.PendingState{
				Identity: access.OIDCIdentity{Issuer: oidcIssuer, Subject: w.name("pending-")}, Offer: true,
			})
			name := w.name("provisioned")
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					in, err = w.svc.CreatePendingOIDC(ctx, w.client, httptest.NewRecorder(), pendingRequest(ctx, pending), account.AttemptOf(w.svc, pending), name)
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventUserCreated, UserID: in.User.ID, Added: userRights}, signedIn(in, access.MethodOIDC)}
				},
			}
		}},
		{name: "LinkPendingOIDCByAdmin", class: classPublic, transport: plainRefused, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			target := w.user(t)
			if err := w.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
			issued, err := w.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("socket"), target.ID, account.TemporaryPasswordOptions{})
			if err != nil {
				t.Fatalf("SetTemporaryPassword = %v", err)
			}
			pending := pendingOf(t, w.svc, access.OIDCIdentity{Issuer: oidcIssuer, Subject: w.name("admin-link-")})
			var in account.SignedIn
			return opCall{
				run: func(ctx context.Context) (err error) {
					in, err = w.svc.LinkPendingOIDCByAdmin(ctx, w.client, httptest.NewRecorder(), pendingRequest(ctx, pending), account.AttemptOf(w.svc, pending), target.Username, issued.Password)
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventOIDCLinked, UserID: target.ID}, signedIn(in, access.MethodOIDC)}
				},
			}
		}},
		{name: "Logout", class: classPublic, transport: plainAllowed, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			sess := putSession(t, w.mem, liveSession(t, w.alice))
			return opCall{
				run: func(ctx context.Context) error { return w.svc.Logout(ctx, sess.TokenHash) },
				want: events(account.Event{
					Kind: account.EventSessionRevoked, UserID: w.alice.ID, SessionIDs: []string{sess.ID},
					Actor: account.EventActor{UserID: w.alice.ID, SessionID: sess.ID},
				}),
			}
		}},
	}
}

// setupEvents are a setup's EventUserCreated of the admin it created, then
// its EventSignedIn.
func setupEvents(in account.SignedIn, m access.Method) []account.Event {
	created := account.Event{Kind: account.EventUserCreated, Added: append([]string{access.RightView}, adminRights...)}
	if in.User != nil {
		created.UserID = in.User.ID
	}
	return []account.Event{created, signedIn(in, m)}
}

// registeredEvents are a registration's EventUserCreated of the regular
// user it created, then its EventSignedIn.
func registeredEvents(in account.SignedIn, m access.Method) []account.Event {
	created := account.Event{Kind: account.EventUserCreated, Added: plainRights}
	if in.User != nil {
		created.UserID = in.User.ID
	}
	return []account.Event{created, signedIn(in, m)}
}

// signedIn is the EventSignedIn of a sign-in that returned in.
func signedIn(in account.SignedIn, m access.Method) account.Event {
	ev := account.Event{Kind: account.EventSignedIn, Method: m, SessionIDs: []string{in.Session.ID}}
	if in.User != nil {
		ev.UserID = in.User.ID
	}
	return ev
}

func sessionOperations() []operation {
	return []operation{
		{name: "Me", class: classSession, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.Me(ctx, w.client, p); return err }, want: none}
		}},
		{name: "UpdateProfile", class: classSession, transport: plainRefused, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.UpdateProfile(ctx, w.client, p, "Display Name")
				return err
			}, want: none}
		}},
		{name: "StepUpPassword", class: classSession, transport: plainRefused, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{
				run: func(ctx context.Context) error { _, err := w.stepUp(ctx, w.client, p, goodPassword); return err },
				want: events(account.Event{
					Kind: account.EventSteppedUp, UserID: actorOf(p).UserID, Method: access.MethodPassword,
					SessionIDs: []string{p.SessionID}, Actor: actorOf(p),
				}),
			}
		}},
		{name: "StepUpCode", class: classSession, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			secret := sealTOTP(t, w.mem, w.sealer, w.owner(t, p))
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.StepUpCode(ctx, w.client, p, codeNow(secret))
					return err
				},
				want: events(account.Event{
					Kind: account.EventSteppedUp, UserID: actorOf(p).UserID, Method: access.MethodTOTP,
					SessionIDs: []string{p.SessionID}, Actor: actorOf(p),
				}),
			}
		}},
		{name: "RemoveTOTP", class: classSession, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			secret := sealTOTP(t, w.mem, w.sealer, u)
			return opCall{
				run: func(ctx context.Context) error {
					return w.svc.RemoveTOTP(ctx, w.client, p, account.Removal{Proof: account.ProofCode(codeNow(secret))})
				},
				want: events(account.Event{Kind: account.EventTOTPRemoved, UserID: u.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "StepUpPasskeyBegin", class: classSession, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.StepUpPasskeyBegin(ctx, w.client, p); return err }, want: none}
		}},
		{name: "StepUpPasskeyFinish", class: classSession, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			b, pc := finishWith(t, w, classSession, p, func(q access.Principal) (account.PendingCeremony, error) {
				return w.svc.StepUpPasskeyBegin(t.Context(), localClient, q)
			})
			body := w.devs[w.owner(t, b).ID].Assert(pc.Options)
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.StepUpPasskeyFinish(ctx, w.client, p, pc.ID, bytes.NewReader(body))
					return err
				},
				want: events(account.Event{
					Kind: account.EventSteppedUp, UserID: actorOf(p).UserID, Method: access.MethodPasskey,
					SessionIDs: []string{p.SessionID}, Actor: actorOf(p),
				}),
			}
		}},
		{name: "Passkeys", class: classSession, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.Passkeys(ctx, p); return err }, want: none}
		}},
		{name: "RenamePasskey", class: classSession, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			id := w.storedPasskey(t, w.owner(t, p))
			return opCall{run: func(ctx context.Context) error { return w.svc.RenamePasskey(ctx, p, id, "renamed@home") }, want: none}
		}},
		{name: "WebAuthnSignals", class: classSession, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.WebAuthnSignals(ctx, p); return err }, want: none}
		}},
		{name: "Sessions", class: classSession, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.Sessions(ctx, p); return err }, want: none}
		}},
		{name: "RenameSession", class: classSession, transport: plainRefused, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error {
				return w.svc.RenameSession(ctx, p, account.SessionLabel{ID: p.SessionID, Label: "laptop"})
			}, want: none}
		}},
		{name: "PagePresent", class: classSession, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { return w.svc.PagePresent(ctx, p) }, want: none}
		}},
		{name: "RenewSession", class: classSession, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{
				run: func(ctx context.Context) error {
					if old, found, err := w.mem.SessionByHash(t.Context(), p.SessionTokenHash()); err == nil && found { // no key has one
						old.CreatedAt = old.CreatedAt.Add(-2 * time.Hour)
						if err := w.mem.RotateSession(t.Context(), account.Rotation{ID: old.ID, UserID: old.UserID, Next: *old}); err != nil {
							t.Fatalf("RotateSession: %v", err)
						}
					}
					_, err := w.svc.RenewSession(ctx, p, cookieOf(&p))
					return err
				},
				want: none,
			}
		}},
		{name: "RevokeSession", class: classSession, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			target := putSession(t, w.mem, liveSession(t, u))
			return opCall{
				run:  func(ctx context.Context) error { return w.svc.RevokeSession(ctx, p, target.ID) },
				want: events(account.Event{Kind: account.EventSessionRevoked, UserID: u.ID, SessionIDs: []string{target.ID}, Actor: actorOf(p)}),
			}
		}},
		{name: "Browsers", class: classSession, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.Browsers(ctx, p); return err }, want: none}
		}},
		{name: "Activity", class: classSession, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.Activity(ctx, p, account.ActivityFilter{})
				return err
			}, want: none}
		}},
		{name: "ForgetBrowser", class: classSession, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			b := browserOf(t, w.mem, knownCookie(t, w.mem, u))
			target := liveSession(t, u)
			target.BrowserID = b.ID
			ended := putSession(t, w.mem, target)
			return opCall{
				run:  func(ctx context.Context) error { _, err := w.svc.ForgetBrowser(ctx, p, b.ID); return err },
				want: events(account.Event{Kind: account.EventBrowserForgotten, UserID: u.ID, SessionIDs: []string{ended.ID}, Actor: actorOf(p)}),
			}
		}},
		{name: "APIKeys", class: classOwnKeys, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.APIKeys(ctx, p); return err }, want: none}
		}},
		{name: "KeySelf", class: classKey, transport: plainAllowed, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.KeySelf(ctx, p); return err }, want: none}
		}},
		{name: "RenameAPIKey", class: classOwnKeys, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			k, label := w.storedKey(t, w.owner(t, p), "read"), w.name("renamed ")
			return opCall{run: func(ctx context.Context) error { return w.svc.RenameAPIKey(ctx, p, k.ID, label) }, want: none}
		}},
		{name: "PauseAPIKey", class: classSession, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			k := w.storedKey(t, u, "read")
			return opCall{
				run:  func(ctx context.Context) error { return w.svc.PauseAPIKey(ctx, p, k.ID) },
				want: events(account.Event{Kind: account.EventKeyPaused, UserID: u.ID, KeyID: k.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "RevokeAPIKey", class: classOwnKeys, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			k := w.storedKey(t, u, "read")
			return opCall{
				run:  func(ctx context.Context) error { return w.svc.RevokeAPIKey(ctx, p, k.ID) },
				want: events(account.Event{Kind: account.EventKeyRevoked, UserID: u.ID, KeyID: k.ID, Actor: actorOf(p)}),
			}
		}},
	}
}

func recentOperations() []operation {
	return []operation{
		{name: "SetAPIKeyRights", class: classRecentAuth, transport: plainRefused, asks: []account.Operation{account.OpCreateOwnKey}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			k := w.storedKey(t, u, "read")
			return opCall{
				actor: actorOf(p), target: u.ID,
				run: func(ctx context.Context) error { return w.svc.SetAPIKeyRights(ctx, p, k.ID, []string{"write"}) },
				want: events(account.Event{
					Kind: account.EventKeyRightsChanged, UserID: u.ID, KeyID: k.ID, Added: []string{"write"}, Removed: []string{"read"}, Actor: actorOf(p),
				}),
			}
		}},
		{name: "ResumeAPIKey", class: classRecentAuth, transport: plainRefused, asks: []account.Operation{account.OpRotateKey}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			k := w.storedKey(t, u, "read")
			if err := w.mem.UpdateAPIKeyUse(t.Context(), access.KeyRef{ID: k.ID, UserID: u.ID}, access.KeyUse{Rights: k.Rights, Paused: true}); err != nil {
				t.Fatalf("UpdateAPIKeyUse: %v", err)
			}
			return opCall{
				actor: actorOf(p), target: u.ID,
				run:  func(ctx context.Context) error { return w.svc.ResumeAPIKey(ctx, p, k.ID) },
				want: events(account.Event{Kind: account.EventKeyResumed, UserID: u.ID, KeyID: k.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "BeginAddress", class: classRecentAuth, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.BeginAddress(ctx, w.client, p, w.name("another"))
				return err
			}, want: none}
		}},
		{name: "FinishAddress", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u, digits := w.owner(t, p), "123456"
			// Whoever is refused here is refused below, before the digits count.
			if _, err := w.svc.BeginAddress(t.Context(), localClient, p, w.name("another")); err == nil {
				digits = w.post.letters[len(w.post.letters)-1].Secret.Reveal()
			}
			return opCall{
				run: func(ctx context.Context) error { _, err := w.svc.FinishAddress(ctx, w.client, p, digits); return err },
				want: events(
					account.Event{Kind: account.EventUserRenamed, UserID: u.ID, Actor: actorOf(p)},
					account.Event{Kind: account.EventAddressConfirmed, UserID: u.ID, Actor: actorOf(p)},
				),
			}
		}},
		{name: "SetPassword", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			others := w.otherSessions(t, u, p.SessionID)
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.SetPassword(ctx, w.client, p, toPassword(goodPassword, newPassword))
					return err
				},
				want: func() []account.Event {
					evs := []account.Event{{Kind: account.EventPasswordChanged, UserID: u.ID, Method: access.MethodPassword, Actor: actorOf(p)}}
					if len(others) > 0 {
						evs = append(evs, account.Event{Kind: account.EventUserSessionsRevoked, UserID: u.ID, SessionIDs: others, Actor: actorOf(p)})
					}
					return evs
				},
			}
		}},
		{name: "RemovePassword", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			if u.Owner { // an owner keeps its password (TestOwnerKeepsBreakGlass)
				u.Owner = false
				if err := w.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatalf("UpdateUser: %v", err)
				}
			}
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.RemovePassword(ctx, w.client, p, masked.NewSecret(goodPassword))
					return err
				},
				want: events(account.Event{Kind: account.EventPasswordRemoved, UserID: u.ID, Method: access.MethodPassword, Actor: actorOf(p)}),
			}
		}},
		{name: "BeginTOTP", class: classRecentAuth, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.BeginTOTP(ctx, account.Client{}, p); return err }, want: none}
		}},
		{name: "FinishTOTP", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			e, err := w.svc.BeginTOTP(t.Context(), account.Client{}, p)
			if err != nil {
				if e, err = w.svc.BeginTOTP(t.Context(), account.Client{}, w.actorFor(t, classRecentAuth)); err != nil {
					t.Fatalf("BeginTOTP with the default principal = %v", err)
				}
			}
			in := account.TOTPFinish{Ticket: e.Ticket, Code: codeNow(secretOf(t, e))}
			return opCall{
				run: func(ctx context.Context) error { _, err := w.svc.FinishTOTP(ctx, w.client, p, in); return err },
				want: events(
					account.Event{Kind: account.EventTOTPAdded, UserID: actorOf(p).UserID, Actor: actorOf(p)},
					account.Event{Kind: account.EventRecoveryCodeIssued, UserID: actorOf(p).UserID, Actor: actorOf(p)},
				),
			}
		}},
		{name: "RegenerateRecoveryCode", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			secret := sealTOTP(t, w.mem, w.sealer, u)
			storeRecoveryCode(t, w.mem, u)
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.RegenerateRecoveryCode(ctx, w.client, p, account.ProofCode(codeNow(secret)))
					return err
				},
				want: events(account.Event{Kind: account.EventRecoveryCodeReplaced, UserID: u.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "PasskeyRegisterBegin", class: classRecentAuth, transport: plainRefused, readOnly: true, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.PasskeyRegisterBegin(ctx, w.client, p, account.SecondFactorProof{})
				return err
			}, want: none}
		}},
		{name: "PasskeyRegisterFinish", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			_, pc := finishWith(t, w, classRecentAuth, p, func(q access.Principal) (account.PendingCeremony, error) {
				return w.svc.PasskeyRegisterBegin(t.Context(), localClient, q, account.SecondFactorProof{})
			})
			body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
			var reg account.Registered
			return opCall{
				run: func(ctx context.Context) (err error) {
					reg, err = w.svc.PasskeyRegisterFinish(ctx, p, pc.ID, bytes.NewReader(body))
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventPasskeyAdded, UserID: actorOf(p).UserID, PasskeyID: reg.Passkey.Credential.ID, Actor: actorOf(p)}}
				},
			}
		}},
		{name: "RemovePasskey", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			id := w.storedPasskey(t, u)
			return opCall{
				run: func(ctx context.Context) error {
					return w.svc.RemovePasskey(ctx, w.client, p, id, account.Removal{})
				},
				want: events(account.Event{Kind: account.EventPasskeyRemoved, UserID: u.ID, PasskeyID: id, Actor: actorOf(p)}),
			}
		}},
		{name: "RevokeOtherSessions", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			putSession(t, w.mem, liveSession(t, u))
			others := w.otherSessions(t, u, p.SessionID)
			return opCall{
				run:  func(ctx context.Context) error { return w.svc.RevokeOtherSessions(ctx, p) },
				want: events(account.Event{Kind: account.EventUserSessionsRevoked, UserID: u.ID, SessionIDs: others, Actor: actorOf(p)}),
			}
		}},
		{name: "ForgetOtherBrowsers", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			knownCookie(t, w.mem, u)
			putSession(t, w.mem, liveSession(t, u))
			others := w.otherSessions(t, u, p.SessionID)
			return opCall{
				run: func(ctx context.Context) error { return w.svc.ForgetOtherBrowsers(ctx, p) },
				want: events(
					account.Event{Kind: account.EventUserSessionsRevoked, UserID: u.ID, SessionIDs: others, Actor: actorOf(p)},
					account.Event{Kind: account.EventBrowserForgotten, UserID: u.ID, Actor: actorOf(p)},
				),
			}
		}},
		{name: "LinkPendingOIDC", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			pending := linkCookie(t, w.svc, access.OIDCIdentity{Issuer: oidcIssuer, Subject: w.name("pending-")}, p)
			return opCall{
				run: func(ctx context.Context) error {
					_, _, err := w.svc.LinkPendingOIDC(ctx, w.client, p, httptest.NewRecorder(), pendingRequest(ctx, pending), account.AttemptOf(w.svc, pending))
					return err
				},
				want: events(account.Event{Kind: account.EventOIDCLinked, UserID: u.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "RotateAPIKey", class: classRecentAuth, transport: plainRefused, asks: []account.Operation{account.OpRotateKey}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			k := w.storedKey(t, u, "read")
			return opCall{
				actor: actorOf(p), target: u.ID,
				run: func(ctx context.Context) error {
					_, err := w.svc.RotateAPIKey(ctx, account.As(p), k.ID)
					return err
				},
				want: events(account.Event{Kind: account.EventKeyRotated, UserID: u.ID, KeyID: k.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "UnlinkOIDC", class: classRecentAuth, transport: plainRefused, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			linkIdentity(t, w.mem, u, access.OIDCIdentity{Issuer: oidcIssuer, Subject: w.name("linked-")})
			return opCall{
				run:  func(ctx context.Context) error { return w.svc.UnlinkOIDC(ctx, p) },
				want: events(account.Event{Kind: account.EventOIDCUnlinked, UserID: u.ID, Actor: actorOf(p)}),
			}
		}},
	}
}

func adminOperations() []operation {
	return []operation{
		{name: "Users", class: classAdminScope, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpListUsers}, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.Users(ctx, p); return err }, want: none, actor: actorOf(p)}
		}},
		{name: "AllAPIKeys", class: classAdminScope, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpManageAllKeys}, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.AllAPIKeys(ctx, account.As(p)); return err }, want: none, actor: actorOf(p)}
		}},
		{name: "Tokens", class: classAdminScope, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpListUsers}, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.Tokens(ctx, p); return err }, want: none, actor: actorOf(p)}
		}},
		{name: "SecurityLog", class: classAdminScope, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpListUsers}, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, err := w.svc.SecurityLog(ctx, p, account.LogFilter{}); return err }, want: none, actor: actorOf(p)}
		}},
		{name: "RevokeAnyAPIKey", class: classAdminScope, transport: plainRefused, asks: []account.Operation{account.OpManageAllKeys}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			k := w.storedKey(t, w.alice, "read")
			return opCall{
				actor: actorOf(p),
				run:   func(ctx context.Context) error { return w.svc.RevokeAnyAPIKey(ctx, account.As(p), k.ID) },
				want:  events(account.Event{Kind: account.EventKeyRevoked, UserID: w.alice.ID, KeyID: k.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "CreateUser", class: classManageUsers, transport: plainRefused, asks: []account.Operation{account.OpCreateUser}, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			var u *access.User
			name := w.name("created")
			return opCall{
				actor: actorOf(p),
				run: func(ctx context.Context) (err error) {
					u, err = w.svc.CreateUser(ctx, account.As(p), account.NewUser{Username: name, Rights: plainRights})
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventUserCreated, UserID: u.ID, Added: plainRights, Actor: actorOf(p)}}
				},
			}
		}},
		{name: "UpdateUser", class: classManageUsers, transport: plainRefused, asks: []account.Operation{account.OpSetEnabled, account.OpRename}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			renamed := w.name("renamed")
			return opCall{
				actor: actorOf(p), target: target.ID,
				run: func(ctx context.Context) error {
					_, err := w.svc.UpdateUser(ctx, p, target.ID, account.UserChange{Enabled: new(false), Username: &renamed})
					return err
				},
				want: events(
					account.Event{Kind: account.EventUserRenamed, UserID: target.ID, Actor: actorOf(p)},
					account.Event{Kind: account.EventUserDisabled, UserID: target.ID, Actor: actorOf(p)},
				),
			}
		}},
		{name: "SSO", class: classPublic, transport: plainAllowed, readOnly: true, prep: func(_ *testing.T, w *opWorld, _ access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error { _, _, err := w.svc.SSO(ctx); return err }, want: none}
		}},
		{name: "SSOReadiness", class: classAdminScope, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpListUsers}, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.SSOReadiness(ctx, account.As(p), account.SSOForLinked)
				return err
			}, want: none, actor: actorOf(p)}
		}},
		{name: "ApplySSO", class: classSignIn, transport: plainRefused, ownerOnly: true, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			storeMode(t, w.mem, account.SSOOnly)
			u := w.user(t)
			rec := access.TemporaryPassword{UserID: u.ID, Hash: access.NewHash("x"), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Dormant: true}
			if err := w.mem.SetTemporaryPassword(t.Context(), rec); err != nil {
				t.Fatalf("SetTemporaryPassword: %v", err)
			}
			return opCall{
				actor: actorOf(p), target: u.ID,
				run: func(ctx context.Context) error { return w.svc.ApplySSO(ctx, account.As(p), account.SSOAlongside) },
				want: events(
					account.Event{Kind: account.EventTemporaryPasswordWithdrawn, UserID: u.ID, Actor: actorOf(p)},
					account.Event{Kind: account.EventSSOModeChanged, SSOMode: account.SSOAlongside, PreviousSSOMode: account.SSOOnly, Actor: actorOf(p)},
				),
			}
		}},

		{name: "SetOwner", class: classRecentAuth, transport: plainRefused, ownerOnly: true, asks: []account.Operation{account.OpSetOwner}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			target.Rights = adminRights
			if err := w.mem.UpdateUser(t.Context(), target); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return opCall{
				actor: actorOf(p), target: target.ID,
				run: func(ctx context.Context) error {
					_, err := w.svc.SetOwner(ctx, account.As(p), target.ID, true)
					return err
				},
				want: events(account.Event{Kind: account.EventOwnerSet, UserID: target.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "GiveTemporaryPassword", class: classRecentAuth, transport: plainRefused, manages: true, asks: []account.Operation{account.OpGiveTemporaryPassword}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			return opCall{
				actor: actorOf(p), target: target.ID,
				run: func(ctx context.Context) error {
					_, err := w.svc.GiveTemporaryPassword(ctx, p, target.ID)
					return err
				},
				want: events(account.Event{Kind: account.EventTemporaryPasswordSet, UserID: target.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "Factors", class: classAdminScope, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpListUsers}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			return opCall{actor: actorOf(p), run: func(ctx context.Context) error { _, err := w.svc.Factors(ctx, p, target.ID); return err }, want: none}
		}},
		{name: "UserBrowsers", class: classAdminScope, transport: plainRefused, readOnly: true, asks: []account.Operation{account.OpListUsers}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			return opCall{actor: actorOf(p), run: func(ctx context.Context) error { _, err := w.svc.UserBrowsers(ctx, p, target.ID); return err }, want: none}
		}},
		{name: "ForgetUserBrowsers", class: classRecentAuth, transport: plainRefused, manages: true, asks: []account.Operation{account.OpForgetBrowsers}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			knownCookie(t, w.mem, target)
			on := putSession(t, w.mem, liveSession(t, target))
			return opCall{
				actor: actorOf(p), target: target.ID,
				run: func(ctx context.Context) error { return w.svc.ForgetUserBrowsers(ctx, p, target.ID, "") },
				want: events(
					account.Event{Kind: account.EventUserSessionsRevoked, UserID: target.ID, SessionIDs: []string{on.ID}, Actor: actorOf(p)},
					account.Event{Kind: account.EventBrowserForgotten, UserID: target.ID, Actor: actorOf(p)},
				),
			}
		}},
		{name: "RemoveFactors", class: classRecentAuth, transport: plainRefused, manages: true, asks: []account.Operation{account.OpGiveTemporaryPassword}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			storeTOTP(t, w.mem, target)
			return opCall{
				actor: actorOf(p), target: target.ID,
				run: func(ctx context.Context) error {
					_, err := w.svc.RemoveFactors(ctx, p, target.ID, account.Lost{TOTP: true})
					return err
				},
				want: events(
					account.Event{Kind: account.EventSecondFactorReset, UserID: target.ID, Actor: actorOf(p)},
					account.Event{Kind: account.EventTemporaryPasswordSet, UserID: target.ID, Actor: actorOf(p)},
				),
			}
		}},
		{name: "DeleteUsers", class: classManageUsers, transport: plainRefused, asks: []account.Operation{account.OpDeleteUser}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			return opCall{
				actor: actorOf(p), target: target.ID,
				run:  func(ctx context.Context) error { return deleteUser(ctx, w.svc, p, target.ID) },
				want: events(account.Event{Kind: account.EventUserDeleted, UserID: target.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "AdminUnlinkOIDC", class: classManageUsers, transport: plainRefused, asks: []account.Operation{account.OpUnlinkOIDC}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			linkIdentity(t, w.mem, target, access.OIDCIdentity{Issuer: oidcIssuer, Subject: w.name("linked-")})
			return opCall{
				actor: actorOf(p), target: target.ID,
				run:  func(ctx context.Context) error { return w.svc.AdminUnlinkOIDC(ctx, account.As(p), target.ID) },
				want: events(account.Event{Kind: account.EventOIDCUnlinked, UserID: target.ID, Actor: actorOf(p)}),
			}
		}},
		{name: "AdminRelinkOIDC", class: classOutOfBand, transport: plainAllowed, asks: []account.Operation{account.OpUnlinkOIDC, account.OpSetTemporaryPassword}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			a := w.actor(p)
			target := w.user(t)
			linkIdentity(t, w.mem, target, access.OIDCIdentity{Issuer: oidcIssuer, Subject: w.name("relinked-")})
			return opCall{
				actor: account.EventActorOf(a), target: target.ID,
				run: func(ctx context.Context) error {
					_, err := w.svc.AdminRelinkOIDC(ctx, a, target.ID, account.TemporaryPasswordOptions{})
					return err
				},
				want: events(
					account.Event{Kind: account.EventOIDCUnlinked, UserID: target.ID, Actor: account.EventActorOf(a)},
					account.Event{Kind: account.EventTemporaryPasswordSet, UserID: target.ID, Actor: account.EventActorOf(a)},
				),
			}
		}},
		{name: "SetTemporaryPassword", class: classOutOfBand, transport: plainAllowed, asks: []account.Operation{account.OpSetTemporaryPassword}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			a := w.actor(p)
			target := w.user(t)
			return opCall{
				actor: account.EventActorOf(a), target: target.ID,
				run: func(ctx context.Context) error {
					_, err := w.svc.SetTemporaryPassword(ctx, a, target.ID, account.TemporaryPasswordOptions{})
					return err
				},
				want: events(account.Event{Kind: account.EventTemporaryPasswordSet, UserID: target.ID, Actor: account.EventActorOf(a)}),
			}
		}},
		{name: "ResetSecondFactor", class: classOutOfBand, transport: plainAllowed, asks: []account.Operation{account.OpResetSecondFactor}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			a := w.actor(p)
			target := w.user(t)
			storeTOTP(t, w.mem, target)
			return opCall{
				actor: account.EventActorOf(a), target: target.ID,
				run:  func(ctx context.Context) error { return w.svc.ResetSecondFactor(ctx, a, target.ID) },
				want: events(account.Event{Kind: account.EventSecondFactorReset, UserID: target.ID, Actor: account.EventActorOf(a)}),
			}
		}},
		{name: "CreateInvite", class: classManageUsers, transport: plainRefused, asks: []account.Operation{account.OpInvite}, prep: func(_ *testing.T, w *opWorld, p access.Principal) opCall {
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.CreateInvite(ctx, p, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0, account.DeliverLink)
					return err
				},
				want:  events(account.Event{Kind: account.EventInviteIssued, Added: plainRights, Actor: actorOf(p)}),
				actor: actorOf(p),
			}
		}},
		{name: "RevokeInvite", class: classManageUsers, transport: plainRefused, asks: []account.Operation{account.OpInvite}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			_, tok := access.NewOneTimeToken(access.PurposeInvite, 24*time.Hour, time.Now())
			tok.Rights, tok.Username, tok.IssuedByKey = plainRights, "invitee@home"+strconv.FormatInt(w.seq.Add(1), 10), p.KeyID
			if err := w.mem.CreateOneTimeToken(t.Context(), tok); err != nil {
				t.Fatalf("CreateOneTimeToken = %v", err)
			}
			return opCall{
				run:   func(ctx context.Context) error { return w.svc.RevokeInvite(ctx, p, tok.ID) },
				want:  events(account.Event{Kind: account.EventInviteRevoked, Removed: plainRights, Actor: actorOf(p)}),
				actor: actorOf(p),
			}
		}},
		{name: "SendInvite", class: classManageUsers, transport: plainRefused, asks: []account.Operation{account.OpInvite, account.OpInvite}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			_, tok := access.NewOneTimeToken(access.PurposeInvite, 24*time.Hour, time.Now())
			tok.Rights, tok.Username, tok.IssuedByKey = plainRights, w.name("invitee"), p.KeyID
			if err := w.mem.CreateOneTimeToken(t.Context(), tok); err != nil {
				t.Fatalf("CreateOneTimeToken = %v", err)
			}
			return opCall{
				run: func(ctx context.Context) error { _, err := w.svc.SendInvite(ctx, p, tok.ID); return err },
				want: events(
					account.Event{Kind: account.EventInviteRevoked, Removed: plainRights, Actor: actorOf(p)},
					account.Event{Kind: account.EventInviteIssued, Added: plainRights, Actor: actorOf(p)},
				),
				actor: actorOf(p),
			}
		}},
		{name: "CreateAPIKey", class: classCreateKeys, transport: plainRefused, asks: []account.Operation{account.OpCreateOwnKey}, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			rights := []string{"read"}
			if p.IsAPIKey() {
				rights = slices.Clone(p.Rights)
			}
			var created account.CreatedKey
			return opCall{
				actor: actorOf(p), target: u.ID,
				run: func(ctx context.Context) (err error) {
					created, err = w.svc.CreateAPIKey(ctx, account.As(p), u.ID, account.NewKey{Label: uniqueLabel(), Rights: rights})
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventKeyMinted, UserID: u.ID, KeyID: created.Key.ID, Actor: actorOf(p)}}
				},
			}
		}},
	}
}
