package account_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/printcheck"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/core/masked"
)

// wholeLog is a LogRange Limit no test log reaches.
const wholeLog = 1 << 20

// logOf is every entry s holds, in ascending Seq.
func logOf(t testing.TB, s account.Store) []account.LogEntry {
	t.Helper()
	entries, err := accesstest.Direct(s).ListLog(t.Context(), account.LogRange{Limit: wholeLog})
	if err != nil {
		t.Fatalf("ListLog: %v", err)
	}
	return entries
}

// logSince is every entry s holds above the last of before.
func logSince(t testing.TB, s account.Store, before []account.LogEntry) []account.LogEntry {
	t.Helper()
	var after uint64
	if len(before) > 0 {
		after = before[len(before)-1].Event.Seq
	}
	entries, err := accesstest.Direct(s).ListLog(t.Context(), account.LogRange{AfterSeq: after, Limit: wholeLog})
	if err != nil {
		t.Fatalf("ListLog: %v", err)
	}
	return entries
}

// kindClasses is each kind's class, written by hand: the session
// class holds sign-ins, step-ups and session revocations (docs/security-log.md
// "What is logged"), refused OIDC admissions, and refused
// second steps and spent temporary passwords; every other
// kind is a change. sessions_expired is never logged.
var kindClasses = func() map[account.EventKind]account.LogClass {
	m := map[account.EventKind]account.LogClass{account.EventSessionsExpired: ""}
	for _, k := range []account.EventKind{
		account.EventSignedIn, account.EventSteppedUp, account.EventSessionRevoked, account.EventBrowserForgotten,
		account.EventOIDCNotAdmitted, account.EventSecondFactorFailed, account.EventTemporaryPasswordUsed, account.EventPasswordLinkSent, account.EventPasswordAttacked,
	} {
		m[k] = account.LogClassSession
	}
	for _, k := range []account.EventKind{
		account.EventUserSessionsRevoked, account.EventPasswordSet, account.EventPasswordChanged, account.EventPasswordRemoved,
		account.EventPasskeyAdded, account.EventPasskeyRemoved, account.EventOIDCLinked, account.EventOIDCUnlinked,
		account.EventSetupTokenIssued, account.EventKeyMinted, account.EventKeyRevoked, account.EventKeyRotated,
		account.EventKeyRightsChanged, account.EventKeyPaused, account.EventKeyResumed,
		account.EventUserDisabled, account.EventUserEnabled, account.EventUserDeleted, account.EventRightsChanged, account.EventUserRenamed,
		account.EventAddressConfirmed, account.EventPasswordLinkUsed,
		account.EventUserCreated, account.EventInviteIssued, account.EventInviteRevoked, account.EventMethodLocked, account.EventMethodReenabled,
		account.EventOwnerSet, account.EventOwnerRemoved, account.EventSSOModeChanged, account.EventRightsSynced, account.EventProviderWithdrew,
		account.EventTemporaryPasswordSet, account.EventTemporaryPasswordWithdrawn,
		account.EventTOTPAdded, account.EventTOTPReplaced, account.EventTOTPRemoved, account.EventSecondFactorReset,
		account.EventRecoveryCodeIssued, account.EventRecoveryCodeUsed, account.EventRecoveryCodeReplaced,
		account.EventUserApproved, account.EventRegistrationExpired, account.EventAccountsRestored, account.EventAccountsReset,
	} {
		m[k] = account.LogClassChange
	}
	return m
}()

func classOf(k account.EventKind) account.LogClass { return kindClasses[k] }

// TestLogKindCensus holds kindClasses to every declared kind, and
// docs/security-log.md's "What is logged" table to the same class for each
// logged kind (each new kind with its class).
func TestLogKindCensus(t *testing.T) {
	t.Parallel()
	kinds := account.EventKinds()
	for _, k := range kinds {
		if _, ok := kindClasses[k]; !ok {
			t.Errorf("kind %q has no class in kindClasses", k)
		}
	}
	for k := range kindClasses {
		if !slices.Contains(kinds, k) {
			t.Errorf("kindClasses names %q, which EventKinds lacks", k)
		}
	}
	doc, err := os.ReadFile("../docs/security-log.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[account.EventKind]string{}
	for line := range strings.Lines(string(doc)) {
		cells := strings.Split(line, " | ")
		if len(cells) < 3 || !strings.HasPrefix(cells[0], "| `") {
			continue
		}
		for name := range strings.SplitSeq(cells[0][2:], ", ") {
			documented[account.EventKind(strings.Trim(name, "`"))] = cells[1]
		}
	}
	for k, class := range kindClasses {
		if got, ok := documented[k]; class == "" && ok || class != "" && got != string(class) {
			t.Errorf("docs/security-log.md gives %q class %q, want %q", k, got, class)
		}
	}
}

// stateVariants are catalogued operations run on a stored state their
// catalogue call does not reach, for the kinds only that state produces.
func stateVariants() []operation {
	return []operation{
		{name: "UpdateUser_enable", class: classManageUsers, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			target.Enabled = false
			if err := w.mem.UpdateUser(t.Context(), target); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.UpdateUser(ctx, p, target.ID, account.UserChange{Enabled: new(true)})
					return err
				},
				want: events(account.Event{Kind: account.EventUserEnabled, UserID: target.ID, Actor: actorOf(p)}),
			}
		}},
		// Enabling a waiting registration approves it.
		{name: "UpdateUser_approve", class: classManageUsers, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			target.Enabled, target.WaitingApproval = false, true
			if err := w.mem.UpdateUser(t.Context(), target); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.UpdateUser(ctx, p, target.ID, account.UserChange{Enabled: new(true)})
					return err
				},
				want: events(account.Event{Kind: account.EventUserApproved, UserID: target.ID, Actor: actorOf(p)}),
			}
		}},
		// A replacement journals totp_replaced.
		{name: "FinishTOTP_replace", class: classRecentAuth, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			old := sealTOTP(t, w.mem, w.sealer, w.owner(t, p))
			e, err := w.svc.BeginTOTP(t.Context(), account.Client{}, p)
			if err != nil {
				t.Fatalf("BeginTOTP = %v", err)
			}
			in := account.TOTPFinish{Ticket: e.Ticket, Code: codeNow(secretOf(t, e)), CurrentCode: codeNow(old)}
			return opCall{
				run: func(ctx context.Context) error { _, err := w.svc.FinishTOTP(ctx, w.client, p, in); return err },
				want: events(
					account.Event{Kind: account.EventTOTPReplaced, UserID: actorOf(p).UserID, Actor: actorOf(p)},
					account.Event{Kind: account.EventRecoveryCodeIssued, UserID: actorOf(p).UserID, Actor: actorOf(p)},
				),
			}
		}},
		// A pending sign-in's first refused code journals
		// second_factor_failed, which the run's refusal answers.
		{name: "SignInWithCode_refused", class: classPublic, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			ticket, secret := w.pendingTicket(t)
			wrong := totp.Code(secret, totp.Step(time.Now().Add(-20*totp.Period)))
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.SignInWithCode(ctx, w.client, ticket, wrong)
					if errors.Is(err, account.ErrCodeInvalid) {
						return nil
					}
					return fmt.Errorf("a wrong code = %v, want ErrCodeInvalid", err)
				},
				want: events(account.Event{Kind: account.EventSecondFactorFailed, UserID: w.alice.ID, Method: access.MethodTOTP}),
			}
		}},
		// A temporary password matched at step 1 is spent and
		// journalled temporary_password_used with its transport.
		{name: "PasswordLogin_temporary_password", class: classPublic, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			target := passwordUser(t, w.mem, nil, w.name("user"), "")
			issued, err := w.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), target.ID, account.TemporaryPasswordOptions{})
			if err != nil {
				t.Fatalf("SetTemporaryPassword = %v", err)
			}
			return opCall{
				run: func(ctx context.Context) error {
					out, err := w.svc.PasswordLogin(ctx, w.client, account.Credentials{Username: target.Username, Password: issued.Password})
					if err == nil && out.Pending == nil {
						return errors.New("a temporary password signed in, want a pending sign-in")
					}
					return err
				},
				want: func() []account.Event {
					return []account.Event{{Kind: account.EventTemporaryPasswordUsed, UserID: target.ID}}
				},
			}
		}},
		{name: "SetOwner_remove", class: classRecentAuth, ownerOnly: true, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := mustOwner(t, w.mem, w.name("owner"))
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.SetOwner(ctx, account.As(p), target.ID, false)
					return err
				},
				want: events(account.Event{Kind: account.EventOwnerRemoved, UserID: target.ID, Actor: actorOf(p)}),
			}
		}},
		// A changed rights ends the user's other sessions and names them.
		{name: "OIDCFinish_role_synced", class: classPublic, rules: syncRoles, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			*w.rig = *newOIDCRig(t, accesstest.IdPOptions{Subject: &w.rig.subject, Groups: []string{"ops"}})
			var ended []string
			for _, s := range sessionsOf(t, w.mem, w.alice.ID) {
				ended = append(ended, s.ID)
			}
			if len(ended) == 0 {
				t.Fatal("alice holds no session for the sync to end")
			}
			slices.Sort(ended)
			return oidcSignInCall(t, w, w.rig, account.Event{Kind: account.EventRightsSynced, Added: onlyUsers, SessionIDs: ended})
		}},
		// A token OIDCAdmission refuses is journalled and refused.
		{name: "OIDCFinish_not_admitted", class: classPublic, rules: func(r *account.Rules) {
			r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
		}, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			linkIdentity(t, w.mem, storedUser(t, w.mem, w.alice.ID), w.rig.identity())
			cb := w.signInFlow(t)
			return opCall{
				run: func(ctx context.Context) error {
					_, _, err := w.svc.OIDCFinish(ctx, w.client, cb.p, httptest.NewRecorder(), cb.r, cb.query)
					if errors.Is(err, account.ErrNotAdmitted) {
						return nil
					}
					return fmt.Errorf("OIDCFinish = %v, want ErrNotAdmitted", err)
				},
				want: events(account.Event{Kind: account.EventOIDCNotAdmitted, UserID: w.alice.ID, Method: access.MethodOIDC}),
			}
		}},
		{name: "SetPassword_first", class: classRecentAuth, prep: func(t *testing.T, w *opWorld, _ access.Principal) opCall {
			u := mustUser(t, w.mem, w.name("nopassword"), userRights)
			q := w.recent(t, u)
			return opCall{
				run: func(ctx context.Context) error {
					_, err := w.svc.SetPassword(ctx, localClient, q, toPassword("", newPassword))
					return err
				},
				want: events(account.Event{Kind: account.EventPasswordSet, UserID: u.ID, Method: access.MethodPassword, Actor: actorOf(q)}),
			}
		}},
	}
}

// syncRoles maps the groups claim's "ops" to an admin at each OIDC sign-in.
func syncRoles(r *account.Rules) {
	r.Provisioning = account.Provisioning{Enabled: true, Rights: userRights, RightsClaim: "groups", RightsByValue: map[string][]string{"ops": adminRights}, SyncRights: true}
}

// oidcSignInCall is alice's OIDC sign-in through rig, which journals sync
// about alice before EventSignedIn.
func oidcSignInCall(t *testing.T, w *opWorld, rig *oidcRig, sync account.Event) opCall {
	t.Helper()
	linkIdentity(t, w.mem, storedUser(t, w.mem, w.alice.ID), rig.identity())
	cb := rig.signInFlow(t, w.svc)
	var out account.OIDCOutcome
	return opCall{
		run: func(ctx context.Context) (err error) {
			out, _, err = w.svc.OIDCFinish(ctx, w.client, cb.p, httptest.NewRecorder(), cb.r, cb.query)
			return err
		},
		want: func() []account.Event {
			sync.UserID = w.alice.ID
			return []account.Event{sync, signedIn(out.SignedIn, access.MethodOIDC)}
		},
	}
}

func TestLogMatchesEventsEveryOperation(t *testing.T) {
	t.Parallel()
	for _, op := range slices.Concat(operations(), stateVariants()) {
		if op.readOnly {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{empty: op.empty, rules: op.rules})
			call := op.prep(t, w, w.actorFor(t, op.class))
			mark, before := len(w.events.all()), logOf(t, w.mem)
			start := time.Now().Truncate(time.Millisecond)
			if err := call.run(t.Context()); err != nil {
				t.Fatalf("%s = %v", op.name, err)
			}
			end := time.Now()
			got := w.events.all()[mark:]
			if g, want := comparableEvents(t, got), comparableEvents(t, withAt(call.want())); !reflect.DeepEqual(g, want) {
				t.Errorf("%s emitted\n%+v\nwant\n%+v", op.name, g, want)
			}
			entries := logSince(t, w.mem, before)
			if len(entries) != len(got) {
				t.Fatalf("%s appended %d entries for %d events:\n%+v", op.name, len(entries), len(got), entries)
			}
			for i := range entries {
				e, ev := &entries[i], got[i]
				if ev.Seq == 0 || !reflect.DeepEqual(e.Event, ev) {
					t.Errorf("entry %d's Event = %+v, want the event OnEvent received, %+v, with its Seq", i, e.Event, ev)
				}
				if want := classOf(ev.Kind); e.Class != want {
					t.Errorf("entry %d (%s) class = %q, want %q", i, ev.Kind, e.Class, want)
				}
				if e.At.Before(start) || e.At.After(end) || !e.At.Equal(e.At.Truncate(time.Millisecond)) {
					t.Errorf("entry %d At = %v, want the call's clock at millisecond precision, in [%v, %v]", i, e.At, start, end)
				}
			}
		})
	}
	for _, op := range slices.Concat(operations(), policyVariants()) {
		for _, refused := range op.asks {
			t.Run(op.name+"_refused_"+string(refused), func(t *testing.T) {
				t.Parallel()
				pol := &gatePolicy{}
				w := newOpWorld(t, worldOptions{empty: op.empty, policy: pol, rules: op.rules})
				call := op.prep(t, w, w.actorFor(t, op.class))
				before := logOf(t, w.mem)
				pol.arm(refused)
				if err := call.run(t.Context()); err == nil {
					t.Fatalf("%s with %s refused = nil, want its refusal", op.name, refused)
				}
				if after := logOf(t, w.mem); !reflect.DeepEqual(after, before) {
					t.Errorf("%s refused changed the log:\n%+v\nwant\n%+v", op.name, after, before)
				}
			})
		}
	}
}

// shown is the actor display data an entry carries.
type shown struct{ label, userAgent, keySuffix string }

func shownOf(e *account.LogEntry) shown {
	return shown{e.ActorLabel, e.ActorUserAgent, e.ActorKeySuffix}
}

// records is the display data of every stored session and key, by ID.
type records struct {
	sessions map[string]shown
	keys     map[int64]shown
}

func recordsOf(t *testing.T, s account.Store) records {
	t.Helper()
	ctx := t.Context()
	r := records{sessions: map[string]shown{}, keys: map[int64]shown{}}
	users, err := accesstest.Direct(s).ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	for i := range users {
		ss, err := accesstest.Direct(s).SessionsByUserID(ctx, users[i].ID)
		if err != nil {
			t.Fatalf("SessionsByUserID: %v", err)
		}
		for j := range ss {
			r.sessions[ss[j].ID] = shown{label: ss[j].Label, userAgent: ss[j].UserAgent}
		}
	}
	keys, err := accesstest.Direct(s).ListAPIKeys(ctx)
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	for i := range keys {
		r.keys[keys[i].ID] = shown{label: keys[i].Label, keySuffix: keys[i].KeySuffix}
	}
	return r
}

// wantShown is e's snapshot: its actor's record as it stood before the call
// (or as the call created it), and for the zero actor the one session the
// call created.
func wantShown(before, after records, e *account.LogEntry) shown {
	a := e.Event.Actor
	switch {
	case a.SessionID != "":
		if s, ok := before.sessions[a.SessionID]; ok {
			return s
		}
		return after.sessions[a.SessionID]
	case a.KeyID != 0:
		return before.keys[a.KeyID]
	case a == account.EventActor{}:
		for id, s := range after.sessions {
			if _, ok := before.sessions[id]; !ok {
				return s
			}
		}
	}
	return shown{}
}

// labeledPrincipal stores a session of u whose Label and UserAgent name it
// and returns the principal the Authenticator grants for it.
func labeledPrincipal(t *testing.T, f *fixture, u *access.User, method access.Method) access.Principal {
	t.Helper()
	now := time.Now()
	id := newSessionID(t)
	sess := &access.Session{
		ID: id, UserID: u.ID, AuthMethod: method, CreatedAt: now, LastActivity: now, AuthTime: now,
		Label: "label-" + id[:8], UserAgent: "agent-" + id[:8],
	}
	p, _ := f.principalOf(t, sess)
	return p
}

// labeledKeyPrincipal stores a key of u with a Label and rights and returns
// the principal the Authenticator grants for it.
func labeledKeyPrincipal(t *testing.T, f *fixture, u *access.User, rights ...string) (access.Principal, access.Key) {
	t.Helper()
	g, err := access.GenerateAPIKey("")
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	key := &access.Key{
		UserID: u.ID, KeyHash: g.Hash, KeyPrefix: g.DisplayPrefix, KeySuffix: g.DisplaySuffix,
		Label: "key-label", Rights: rights, CreatedAt: time.Now(),
	}
	if err := f.mem.CreateAPIKey(t.Context(), key); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+g.Plaintext.Reveal())
	p, err := f.authn.Authenticate(req)
	if err != nil {
		t.Fatalf("Authenticate(key): %v", err)
	}
	return p, *key
}

// keyRightsOf is the right a key principal needs for an operation of each
// class that admits one.
var keyRightsOf = map[opClass][]string{classAdminScope: usersKey, classOwnKeys: {access.RightAPIKeys, "read"}, classManageUsers: usersKey, classCreateKeys: {access.RightAPIKeys, "read"}, classSignIn: {access.RightSignIn}}

// labeledActorFor is opWorld.actorFor with a labeled session.
func labeledActorFor(t *testing.T, w *opWorld, class opClass) access.Principal {
	t.Helper()
	switch class {
	case classPublic, classOutOfBand:
		return access.Principal{}
	default:
		return labeledPrincipal(t, w.fixture, w.root, access.MethodPassword)
	}
}

// checkShown requires every entry of entries to carry wantShown's data.
func checkShown(t *testing.T, before, after records, entries []account.LogEntry) {
	t.Helper()
	for i := range entries {
		e := &entries[i]
		if got, want := shownOf(e), wantShown(before, after, e); got != want {
			t.Errorf("entry %d (%s, actor %+v) snapshot = %+v, want %+v", i, e.Event.Kind, e.Event.Actor, got, want)
		}
	}
}

// snapshotCall runs call and checks the snapshot of every entry it
// appended; it returns those entries.
func snapshotCall(t *testing.T, s account.Store, call func() error) []account.LogEntry {
	t.Helper()
	before, mark := recordsOf(t, s), logOf(t, s)
	if err := call(); err != nil {
		t.Fatalf("call = %v", err)
	}
	entries := logSince(t, s, mark)
	if len(entries) == 0 {
		t.Fatal("the call appended no entry")
	}
	checkShown(t, before, recordsOf(t, s), entries)
	return entries
}

func TestLogActorSnapshot(t *testing.T) {
	t.Parallel()
	t.Run("catalogue", func(t *testing.T) {
		t.Parallel()
		for _, op := range operations() {
			if op.readOnly {
				continue
			}
			t.Run(op.name, func(t *testing.T) {
				t.Parallel()
				w := newOpWorld(t, worldOptions{empty: op.empty})
				p := access.Principal{}
				if !op.empty {
					p = labeledActorFor(t, w, op.class)
				}
				call := op.prep(t, w, p)
				before, mark := recordsOf(t, w.mem), logOf(t, w.mem)
				if err := call.run(t.Context()); err != nil {
					t.Fatalf("%s = %v", op.name, err)
				}
				entries := logSince(t, w.mem, mark)
				if len(entries) != len(call.want()) {
					t.Fatalf("%s appended %d entries, want one per event, %d", op.name, len(entries), len(call.want()))
				}
				checkShown(t, before, recordsOf(t, w.mem), entries)
			})
		}
	})
	t.Run("key_actor", func(t *testing.T) {
		t.Parallel()
		for _, op := range operations() {
			right, admitsKey := keyRightsOf[op.class]
			if !admitsKey || op.readOnly {
				continue
			}
			t.Run(op.name, func(t *testing.T) {
				t.Parallel()
				w := newOpWorld(t, worldOptions{})
				p, key := labeledKeyPrincipal(t, w.fixture, w.root, right...)
				call := op.prep(t, w, p)
				before, mark := recordsOf(t, w.mem), logOf(t, w.mem)
				if err := call.run(t.Context()); err != nil {
					t.Fatalf("%s = %v", op.name, err)
				}
				entries := logSince(t, w.mem, mark)
				if len(entries) != len(call.want()) {
					t.Fatalf("%s appended %d entries, want one per event, %d", op.name, len(entries), len(call.want()))
				}
				checkShown(t, before, recordsOf(t, w.mem), entries)
				for i := range entries {
					e := &entries[i]
					if e.Event.Actor.KeyID != key.ID || shownOf(e) != (shown{label: key.Label, keySuffix: key.KeySuffix}) {
						t.Errorf("entry %d (%s) actor %+v snapshot %+v, want key %d's Label and Suffix", i, e.Event.Kind, e.Event.Actor, shownOf(e), key.ID)
					}
				}
			})
		}
	})
	t.Run("logout", func(t *testing.T) {
		t.Parallel()
		w := newOpWorld(t, worldOptions{})
		p := labeledPrincipal(t, w.fixture, w.alice, access.MethodPassword)
		entries := snapshotCall(t, w.mem, func() error { return w.svc.Logout(t.Context(), p.SessionTokenHash()) })
		if got := shownOf(&entries[0]); got.label == "" || got.userAgent == "" {
			t.Errorf("Logout's entry snapshot = %+v, want the ended session's", got)
		}
	})
	t.Run("oidc_link", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "link-subject"), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		p := labeledPrincipal(t, f.fixture, u, access.MethodPassword)
		cb := f.sessionFlow(t, startLink, p)
		entries := snapshotCall(t, f.mem, func() error { _, err := linkOver(t, f.svc, localClient, cb); return err })
		if got := shownOf(&entries[0]); entries[0].Event.Kind != account.EventOIDCLinked || got.label == "" {
			t.Errorf("link entry %s snapshot = %+v, want oidc_linked with the session's", entries[0].Event.Kind, got)
		}
	})
	t.Run("oidc_step_up", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "step-subject"), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		p := labeledPrincipal(t, f.fixture, u, access.MethodPassword)
		cb := f.sessionFlow(t, startStepUp, p)
		entries := snapshotCall(t, f.mem, func() error { _, err := f.complete(t, localClient, cb); return err })
		e := &entries[0]
		if e.Event.Kind != account.EventSteppedUp || !slices.Equal(e.Event.SessionIDs, []string{p.SessionID}) || e.ActorLabel == "" || e.ActorUserAgent == "" {
			t.Errorf("step-up entry = %+v, want stepped_up naming %s with the sealed session's Label and UserAgent", e, p.SessionID)
		}
	})
	t.Run("oidc_jit", func(t *testing.T) {
		t.Parallel()
		rig := newOIDCRig(t, accesstest.IdPOptions{Subject: new("jit-subject"), PreferredUsername: new("newcomer@home")})
		f := newOIDCFixture(t, rig, pwOptions{rules: provisioningOn()})
		mustUser(t, f.mem, "owner@home", adminRights)
		cb := f.signInFlow(t)
		entries := snapshotCall(t, f.mem, func() error { _, err := f.complete(t, localClient, cb); return err })
		if entries[0].Event.Kind != account.EventUserCreated || entries[0].ActorUserAgent != localClient.UserAgent || entries[0].Event.Actor != (account.EventActor{}) {
			t.Errorf("JIT entry = %+v, want user_created with no actor carrying the created session's UserAgent", entries[0])
		}
	})
	t.Run("sign_in_clears_reported_lock", func(t *testing.T) {
		t.Parallel()
		var hk armed
		p := newPW(t, pwOptions{hooks: account.Hooks{BeforeVerify: hk.hook}})
		passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		p.failN(t, clientAt(1), "alice@home", account.FailureCap-1)
		hk.arm(func(ctx context.Context) {
			hk.disarm()
			if err := account.SweepFailures(ctx, p.svc); err != nil {
				t.Errorf("SweepFailures: %v", err)
			}
		})
		before, mark := recordsOf(t, p.mem), logOf(t, p.mem)
		in, err := p.login(t.Context(), clientAt(1), "alice@home", goodPassword)
		if err != nil {
			t.Fatalf("PasswordLogin = %v", err)
		}
		// The sweep the hook ran appended its own method_locked, a change
		// of its own with no session; only the sign-in's entries follow it.
		entries := logSince(t, p.mem, mark)
		if len(entries) < 2 || entries[0].Event.Kind != account.EventMethodLocked {
			t.Fatalf("entries = %+v, want the sweep's method_locked then the sign-in's", entries)
		}
		entries = entries[1:]
		checkShown(t, before, recordsOf(t, p.mem), entries)
		i := slices.IndexFunc(entries, func(e account.LogEntry) bool { return e.Event.Kind == account.EventMethodReenabled })
		if i < 0 || entries[i].Event.Actor.SessionID != in.Session.ID || entries[i].ActorUserAgent != in.Session.UserAgent || entries[i].ActorUserAgent == "" {
			t.Fatalf("entries = %+v, want method_reenabled by the created session %s with its UserAgent", entries, in.Session.ID)
		}
		frozen := slices.Clone(entries)
		if err := p.svc.RenameSession(t.Context(), mustPrincipal(t, p.fixture, in.Token), account.SessionLabel{ID: in.Session.ID, Label: "renamed@home"}); err != nil {
			t.Fatalf("RenameSession = %v", err)
		}
		if after := logSince(t, p.mem, nil); !reflect.DeepEqual(after[len(after)-len(frozen):], frozen) {
			t.Errorf("renaming the created session changed its entries:\n%+v\nwant\n%+v", after, frozen)
		}
	})
	t.Run("eviction", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{rules: rulesWith(func(r *account.Rules) { r.MaxSessionsPerUser = 1 })})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		old := putSession(t, p.mem, liveSession(t, u))
		entries := snapshotCall(t, p.mem, func() error { _, err := p.login(t.Context(), localClient, "alice@home", goodPassword); return err })
		e := &entries[0]
		if e.Event.Kind != account.EventSessionRevoked || !slices.Equal(e.Event.SessionIDs, []string{old.ID}) || e.ActorUserAgent != localClient.UserAgent {
			t.Errorf("eviction entry = %+v, want one session_revoked naming %s with the created session's UserAgent", e, old.ID)
		}
	})
	t.Run("actor_deleted_before", func(t *testing.T) {
		t.Parallel()
		w := newOpWorld(t, worldOptions{})
		p := labeledPrincipal(t, w.fixture, w.root, access.MethodPassword)
		if err := w.mem.DeleteSession(t.Context(), access.SessionRef{ID: p.SessionID, UserID: w.root.ID}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		mark := logOf(t, w.mem)
		err := w.mem.Update(t.Context(), func(tx account.Tx) error {
			_, err := w.svc.AppendLog(t.Context(), tx, account.AppEntry{Kind: "app.x", Actor: account.As(p)})
			return err
		})
		if err != nil {
			t.Fatalf("AppendLog = %v", err)
		}
		entries := logSince(t, w.mem, mark)
		if len(entries) != 1 || shownOf(&entries[0]) != (shown{}) || entries[0].Event.Actor.SessionID != p.SessionID {
			t.Errorf("entries = %+v, want one with the actor's IDs and an empty snapshot", entries)
		}
	})
	t.Run("frozen_actor", func(t *testing.T) {
		t.Parallel()
		w := newOpWorld(t, worldOptions{})
		p := labeledPrincipal(t, w.fixture, w.root, access.MethodPassword)
		kp, key := labeledKeyPrincipal(t, w.fixture, w.root, usersKey...)
		other := putSession(t, w.mem, liveSession(t, w.root))
		if err := w.svc.RevokeSession(t.Context(), p, other.ID); err != nil {
			t.Fatalf("RevokeSession = %v", err)
		}
		if _, err := w.svc.CreateUser(t.Context(), account.As(kp), account.NewUser{Username: w.name("keyed"), Rights: plainRights}); err != nil {
			t.Fatalf("CreateUser = %v", err)
		}
		frozen := logOf(t, w.mem)
		if err := w.mem.UpdateSessionLabel(t.Context(), access.SessionRef{ID: p.SessionID, UserID: w.root.ID}, "renamed@home"); err != nil {
			t.Fatalf("UpdateSessionLabel: %v", err)
		}
		if err := w.mem.DeleteSession(t.Context(), access.SessionRef{ID: p.SessionID, UserID: w.root.ID}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		if err := w.mem.DeleteAPIKey(t.Context(), access.KeyRef{UserID: w.root.ID, ID: key.ID}); err != nil {
			t.Fatalf("DeleteAPIKey: %v", err)
		}
		if after := logOf(t, w.mem); !reflect.DeepEqual(after, frozen) {
			t.Errorf("renaming and deleting the actors changed the log:\n%+v\nwant\n%+v", after, frozen)
		}
	})
}

// mustPrincipal is the principal the Authenticator grants for token.
func mustPrincipal(t *testing.T, f *fixture, token masked.Secret) access.Principal {
	t.Helper()
	p, err := f.authenticate(t.Context(), token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return p
}

// clientOperations take a Client, whose IP their entries record.
var clientOperations = []string{
	"SetupWithPassword", "PasswordLogin", "PasskeyLoginFinish", "OIDCFinish",
	"AcceptInvitePassword", "CreatePendingOIDC", "LinkPendingOIDCByAdmin", "StepUpPassword", "StepUpPasskeyFinish", "SetPassword", "RemovePassword",
	"SignInWithCode", "SecondFactorPasskeyFinish", "StepUpCode", "SignInWithRecoveryCode", "PendingTOTPFinish", "PendingPasskeyFinish",
	"SetCredentialPassword", "SetCredentialPasskeyFinish", "RegisterPassword", "RegisterPasskeyFinish", "AcceptInvitePasskeyFinish",
}

func TestLogIP(t *testing.T) {
	t.Parallel()
	for _, op := range operations() {
		if op.readOnly {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{empty: op.empty})
			p := w.actorFor(t, op.class)
			call := op.prep(t, w, p)
			var want netip.Addr
			switch {
			case slices.Contains(clientOperations, op.name):
				want = localClient.IP()
			case op.class == classPublic || op.class == classOutOfBand:
			default:
				if !p.IP.IsValid() || p.IP == localClient.IP() {
					t.Fatalf("the actor's Principal.IP = %v, want the request's own address", p.IP)
				}
				want = p.IP
			}
			mark := logOf(t, w.mem)
			if err := call.run(t.Context()); err != nil {
				t.Fatalf("%s = %v", op.name, err)
			}
			entries := logSince(t, w.mem, mark)
			if len(entries) != len(call.want()) {
				t.Fatalf("%s appended %d entries, want one per event, %d", op.name, len(entries), len(call.want()))
			}
			for i := range entries {
				if entries[i].IP != want {
					t.Errorf("%s entry %d (%s) IP = %v, want %v", op.name, i, entries[i].Event.Kind, entries[i].IP, want)
				}
			}
		})
	}
}

func TestLockEntryWrittenBySweep(t *testing.T) {
	t.Parallel()
	t.Run("reported_by_sweep", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		p.failN(t, clientAt(1), "alice@home", account.FailureCap)
		if got := logOf(t, p.mem); len(got) != 0 {
			t.Fatalf("log after %d failures = %+v, want empty", account.FailureCap, got)
		}
		rec, _ := record(t, p.mem, p.svc, "alice@home")
		start := time.Now().Truncate(time.Millisecond)
		sweepFailures(t, p.svc)
		entries := logOf(t, p.mem)
		if len(entries) != 1 {
			t.Fatalf("log after the sweep = %+v, want one method_locked", entries)
		}
		e := entries[0]
		if e.Event.Kind != account.EventMethodLocked || e.Event.UserID != u.ID || !e.Event.At.Equal(rec.LockedAt) || e.At.Before(start) || e.Class != account.LogClassChange {
			t.Errorf("entry = %+v, want method_locked at the lock time %v, appended at the report", e, rec.LockedAt)
		}
		locked := eventsOf(p.events, account.EventMethodLocked)
		if len(locked) != 1 || locked[0].Seq != e.Event.Seq {
			t.Errorf("EventMethodLocked = %+v, want one with Seq %d", locked, e.Event.Seq)
		}
	})
	t.Run("append_fails", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs})
		passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		p.failN(t, clientAt(1), "alice@home", account.FailureCap)
		fs.failCall("AppendLog")
		if err := account.SweepFailures(t.Context(), p.svc); err == nil {
			t.Fatal("SweepFailures with a failing AppendLog = nil, want its error")
		}
		if rec, _ := record(t, p.mem, p.svc, "alice@home"); !rec.Unreported {
			t.Errorf("record after the failed report = %+v, want still Unreported", rec)
		}
		if got := logOf(t, p.mem); len(got) != 0 {
			t.Errorf("log after the failed report = %+v, want empty", got)
		}
		if got := eventsOf(p.events, account.EventMethodLocked); len(got) != 0 {
			t.Errorf("events after the failed report = %+v, want none", got)
		}
		sweepFailures(t, p.svc)
		sweepFailures(t, p.svc)
		if got, ev := logOf(t, p.mem), eventsOf(p.events, account.EventMethodLocked); len(got) != 1 || len(ev) != 1 {
			t.Errorf("after two healthy sweeps: log %+v, events %+v; want the lock once in each", got, ev)
		}
	})
	t.Run("own_lock_cleared_by_success", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		p.failN(t, clientAt(1), "alice@home", account.FailureCap-1)
		mark := logOf(t, p.mem)
		if _, err := p.login(t.Context(), clientAt(1), "alice@home", goodPassword); err != nil {
			t.Fatalf("PasswordLogin = %v", err)
		}
		var kinds []account.EventKind
		for _, e := range logSince(t, p.mem, mark) {
			kinds = append(kinds, e.Event.Kind)
		}
		if !slices.Equal(kinds, []account.EventKind{account.EventSignedIn}) {
			t.Errorf("entries of the success clearing its own lock = %v, want signed_in only", kinds)
		}
	})
}

func TestFailedSignInWritesNoEntry(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	p := newPW(t, pwOptions{store: fs})
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	disabled := passwordUser(t, p.mem, p.hasher, "dora", goodPassword)
	disabled.Enabled = false
	if err := p.mem.UpdateUser(t.Context(), disabled); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	passwordUser(t, p.mem, p.hasher, "lockie", goodPassword)
	p.failN(t, clientAt(9), "lockie", account.FailureCap)
	shape := func(name, password string) []string {
		t.Helper()
		fs.resetRecord()
		if _, err := p.login(t.Context(), clientAt(1), name, password); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("PasswordLogin(%s) = %v, want ErrInvalidCredentials", name, err)
		}
		var calls []string
		for _, c := range fs.recorded() {
			if c.update != 0 {
				calls = append(calls, c.name)
			}
		}
		return calls
	}
	unknown := shape("ghost", goodPassword)
	if slices.Contains(unknown, "AppendLog") {
		t.Errorf("an unknown user's attempt called AppendLog: %v", unknown)
	}
	for name, got := range map[string][]string{
		"wrong_password": shape("alice@home", "wrong-password-123"),
		"disabled":       shape("dora", goodPassword),
		"locked":         shape("lockie", goodPassword),
	} {
		if !slices.Equal(got, unknown) {
			t.Errorf("%s attempt's Tx calls = %v, want the unknown user's %v", name, got, unknown)
		}
	}
	if got := logOf(t, p.mem); len(got) != 0 {
		t.Errorf("log after failed attempts = %+v, want empty", got)
	}
}

func TestLogEntryHoldsNoSecret(t *testing.T) {
	t.Parallel()
	t.Run("no_secret_type", func(t *testing.T) {
		t.Parallel()
		if path, found := secretField(reflect.TypeFor[account.LogEntry](), "LogEntry", map[reflect.Type]bool{}); found {
			t.Errorf("%s holds an masked.Secret or access.Hash", path)
		}
	})
	t.Run("reviewed_text_fields", func(t *testing.T) {
		t.Parallel()
		allow := printcheck.Allow{Fields: []string{
			"account.LogEntry.ActorLabel", "account.LogEntry.ActorUserAgent", "account.LogEntry.ActorKeySuffix",
			"account.LogEntry.Username", "account.LogEntry.ActorUsername", "account.LogEntry.FormerName",
			"account.LogEntry.Detail", "account.LogEntry.Class",
			"account.Event.Kind", "account.Event.Method", "account.Event.Added", "account.Event.Removed", "account.Event.SessionIDs", "account.Event.BrowserID",
			"account.EventActor.SessionID", "account.EventActor.OutOfBand",
		}, Types: []string{"time.Time", "netip.Addr"}}
		for _, line := range printcheck.Unmasked(allow, reflect.TypeFor[account.LogEntry]()) {
			t.Error(line)
		}
	})
}

var (
	secretType = reflect.TypeFor[masked.Secret]()
	hashType   = reflect.TypeFor[access.Hash]()
)

// secretField walks t's type graph through structs, pointers, slices,
// arrays and maps, and returns the path of the first field whose type is
// masked.Secret or access.Hash.
func secretField(t reflect.Type, path string, seen map[reflect.Type]bool) (string, bool) {
	if t == secretType || t == hashType {
		return path, true
	}
	if seen[t] {
		return "", false
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Struct:
		for f := range t.Fields() {
			if p, found := secretField(f.Type, path+"."+f.Name, seen); found {
				return p, true
			}
		}
	case reflect.Pointer, reflect.Slice, reflect.Array:
		return secretField(t.Elem(), path+"[]", seen)
	case reflect.Map:
		if p, found := secretField(t.Key(), path+"{key}", seen); found {
			return p, true
		}
		return secretField(t.Elem(), path+"{}", seen)
	default:
	}
	return "", false
}

func TestSessionsExpiredNotLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, options{edit: withInterval})
		u := mustUser(t, f.mem, "one", userRights)
		putSessions(t, f, sessionSpec{user: u.ID, inactive: 48 * time.Hour})
		tick()
		got := expiredEvents(f)
		if len(got) != 1 || got[0].Seq != 0 {
			t.Errorf("EventSessionsExpired = %+v, want one with Seq 0", got)
		}
		if entries := logOf(t, f.mem); len(entries) != 0 {
			t.Errorf("log after the session leg = %+v, want empty", entries)
		}
	})
}

func TestLogReRunKeepsLastRun(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	w := newPW(t, pwOptions{store: fs})
	passwordUser(t, w.mem, w.hasher, "alice@home", goodPassword)
	fs.reRun(true)
	in, err := w.login(t.Context(), localClient, "alice@home", goodPassword)
	if err != nil {
		t.Fatalf("PasswordLogin = %v", err)
	}
	fs.reRun(false)
	entries := logOf(t, w.mem)
	if len(entries) != 1 || entries[0].Event.Kind != account.EventSignedIn || !slices.Equal(entries[0].Event.SessionIDs, []string{in.Session.ID}) {
		t.Errorf("log after a re-run sign-in = %+v, want one signed_in for %s", entries, in.Session.ID)
	}
	if got := w.events.all(); len(got) != 1 || len(entries) == 1 && got[0].Seq != entries[0].Event.Seq {
		t.Errorf("events = %+v, want the one signed_in once, with its entry's Seq", got)
	}
}

func TestEveryLoggedKindHasAProducer(t *testing.T) {
	t.Parallel()
	var (
		mu       sync.Mutex
		produced = map[account.EventKind]bool{}
	)
	note := func(entries []account.LogEntry) {
		mu.Lock()
		defer mu.Unlock()
		for i := range entries {
			e := &entries[i]
			produced[e.Event.Kind] = true
			if want := classOf(e.Event.Kind); e.Class != want {
				t.Errorf("%s logged in class %q, want %q", e.Event.Kind, e.Class, want)
			}
		}
	}
	t.Run("producers", func(t *testing.T) {
		for _, op := range slices.Concat(operations(), policyVariants(), stateVariants()) {
			if op.readOnly {
				continue
			}
			t.Run(op.name, func(t *testing.T) {
				t.Parallel()
				w := newOpWorld(t, worldOptions{empty: op.empty, rules: op.rules})
				call := op.prep(t, w, w.actorFor(t, op.class))
				mark := logOf(t, w.mem)
				if err := call.run(t.Context()); err != nil {
					t.Fatalf("%s = %v", op.name, err)
				}
				note(logSince(t, w.mem, mark))
			})
		}
		t.Run("sweep", func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{})
			passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			p.failN(t, clientAt(1), "alice@home", account.FailureCap)
			sweepFailures(t, p.svc)
			note(logOf(t, p.mem))
		})
		t.Run("rebind", func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{})
			u := mustUser(t, p.mem, "alice@home", userRights)
			p.failN(t, clientAt(1), "alice@home", account.FailureCap)
			pr, _ := p.signedInVia(t, u, access.MethodPasskey)
			if _, err := p.setPassword(t.Context(), pr, "", newPassword); err != nil {
				t.Fatalf("a first SetPassword = %v", err)
			}
			note(logOf(t, p.mem))
		})
		t.Run("provider", func(t *testing.T) {
			t.Parallel()
			a := newScripted(t, true, nil)
			a.answer = wiring.OIDCAnswer{Outcome: wiring.OIDCRefused, Sent: true}
			at := a.now()
			_, session, _ := a.managed(t, account.ProviderCheck{Key: "sealed", SignedInAt: at, GoodAt: at, AskedAt: at, Tried: true})
			_, _ = a.authenticate(t.Context(), session)
			note(logOf(t, a.mem))
		})
		t.Run("link", func(t *testing.T) {
			t.Parallel()
			w := newLinkWorld(t, linkRules())
			ticket := w.open(t, w.link(t), account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			if _, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), false); err != nil {
				t.Fatalf("SetCredentialPassword = %v", err)
			}
			note(logOf(t, w.mem))
		})
		t.Run("browser_sweep", func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{})
			setTries(t, p.mem, knownCookie(t, p.mem, mustUser(t, p.mem, "alice@home", userRights)), access.BrowserFailures)
			account.SweepBrowsers(t.Context(), p.svc)
			note(logOf(t, p.mem))
		})
		t.Run("attack_sweep", func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{})
			passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			p.failN(t, clientAt(1), "alice@home", 10)
			if err := account.SweepFailures(t.Context(), p.svc); err != nil {
				t.Fatalf("SweepFailures = %v", err)
			}
			note(logOf(t, p.mem))
		})
		t.Run("registration_sweep", func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{})
			u := passwordUser(t, p.mem, p.hasher, "waiting", goodPassword)
			u.Enabled, u.WaitingApproval, u.CreatedAt = false, true, time.Now().Add(-account.WaitingRegistrationLifetime-time.Hour)
			if err := p.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			if n := account.SweepRegistrations(t.Context(), p.svc); n != 1 {
				t.Fatalf("SweepRegistrations = %d, want 1", n)
			}
			note(logOf(t, p.mem))
		})
	})
	for _, k := range account.EventKinds() {
		if strings.Contains(string(k), ".") {
			t.Errorf("kind %q contains a dot, which app entries own", k)
		}
		if k == account.EventAccountsRestored {
			continue // a store writes it, while no Service runs
		}
		if k != account.EventSessionsExpired && !produced[k] {
			t.Errorf("no catalogue row or sweep appends %q", k)
		}
	}
	if produced[account.EventSessionsExpired] {
		t.Error("an operation appended sessions_expired, which the log never holds")
	}
}
