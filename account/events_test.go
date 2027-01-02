package account_test

import (
	"cmp"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/account"
)

// comparableEvents are evs with At and the browser cleared, after checking At is
// set, and SessionIDs sorted, nil when empty.
func comparableEvents(t *testing.T, evs []account.Event) []account.Event {
	t.Helper()
	var out []account.Event
	for _, ev := range evs {
		if ev.At.IsZero() {
			t.Errorf("%s has no At", ev.Kind)
		}
		ev.At, ev.Seq, ev.BrowserID, ev.NewBrowser = time.Time{}, 0, "", false
		ev.SessionIDs = slices.Sorted(slices.Values(ev.SessionIDs))
		if len(ev.SessionIDs) == 0 {
			ev.SessionIDs = nil
		}
		out = append(out, ev)
	}
	return out
}

func TestEveryOperationEmits(t *testing.T) {
	t.Parallel()
	for _, op := range operations() {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{empty: op.empty})
			call := op.prep(t, w, w.actorFor(t, op.class))
			mark := len(w.events.all())
			if err := call.run(t.Context()); err != nil {
				t.Fatalf("%s = %v", op.name, err)
			}
			for _, ev := range w.events.all()[mark:] {
				if (ev.Kind == account.EventSignedIn || ev.Kind == account.EventSteppedUp) && ev.BrowserID == "" {
					t.Errorf("%s names no browser", ev.Kind)
				}
			}
			got := comparableEvents(t, w.events.all()[mark:])
			want := comparableEvents(t, withAt(call.want()))
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s emitted\n%+v\nwant\n%+v", op.name, got, want)
			}
		})
	}
}

// withAt sets every event's At, so comparableEvents checks only the
// emitted ones'.
func withAt(evs []account.Event) []account.Event {
	for i := range evs {
		evs[i].At = time.Unix(1, 0)
	}
	return evs
}

func TestOnEventPanicRecovered(t *testing.T) {
	t.Parallel()
	const msg = "access.hook.panicked"
	for _, tc := range []struct {
		name    string
		hook    func(account.Event)
		wantErr int
	}{
		{"panicking_hook", func(account.Event) { panic("hook") }, 1},
		{"quiet_hook", func(account.Event) {}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{edit: func(c *account.Config) { c.OnEvent = tc.hook }})
			passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			if _, err := p.login(t.Context(), localClient, "alice@home", goodPassword); err != nil {
				t.Fatalf("PasswordLogin: %v", err)
			}
			n := 0
			for _, r := range p.logs.Records("") {
				if r.Level == slog.LevelError && r.Message == msg {
					n++
				}
			}
			if n != tc.wantErr {
				t.Errorf("%q ERROR lines = %d, want %d", msg, n, tc.wantErr)
			}
		})
	}
}

// declared is the value of every package-level constant whose type is typ
// in the package's non-test files, in source order (files by name). The
// files are type-checked, not matched by syntax, so that every declaration
// form counts: an untyped spec converting its value (EventKind("x")) or
// naming another constant has no type in the AST.
func declared(t *testing.T, typ string) []string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".")
	out, err := cmd.Output()
	if err != nil {
		if exit, isExit := errors.AsType[*exec.ExitError](err); isExit {
			t.Fatalf("go list: %v\n%s", err, exit.Stderr)
		}
		t.Fatalf("go list: %v", err)
	}
	exports := map[string]string{}
	for line := range strings.Lines(string(out)) {
		path, file, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		exports[path] = file
	}
	bp, err := build.Default.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range bp.GoFiles {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	conf := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file := exports[path]
		if file == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})}
	pkg, err := conf.Check("account", fset, files, nil)
	if err != nil {
		t.Fatal(err)
	}
	named, ok := pkg.Scope().Lookup(typ).(*types.TypeName)
	if !ok {
		t.Fatalf("no type %s in the package", typ)
	}
	var consts []*types.Const
	for _, name := range pkg.Scope().Names() {
		if c, isConst := pkg.Scope().Lookup(name).(*types.Const); isConst && types.Identical(types.Unalias(c.Type()), named.Type()) {
			consts = append(consts, c)
		}
	}
	slices.SortFunc(consts, func(a, b *types.Const) int { return cmp.Compare(a.Pos(), b.Pos()) })
	values := make([]string, 0, len(consts))
	for _, c := range consts {
		values = append(values, constant.StringVal(c.Val()))
	}
	return values
}

func TestEventKindsDeclared(t *testing.T) {
	t.Parallel()
	var got []string
	for _, k := range account.EventKinds() {
		got = append(got, string(k))
	}
	if want := declared(t, "EventKind"); !slices.Equal(got, want) {
		t.Errorf("EventKinds() = %v, want every declared EventKind in order, %v", got, want)
	}
}

func TestLogClassesDeclared(t *testing.T) {
	t.Parallel()
	var got []string
	for _, c := range account.LogClasses() {
		got = append(got, string(c))
	}
	if want := declared(t, "LogClass"); !slices.Equal(got, want) {
		t.Errorf("LogClasses() = %v, want every declared LogClass in order, %v", got, want)
	}
}

// TestEventKindEndsStreams classifies every kind by the changes a held
// request must not outlive. ASVS 5.0 7.4.1 and 7.4.2: an ended, expired or
// rotated session and a disabled or deleted account allow no further use.
// ASVS 5.0 8.3.2: a change to what authorization is decided on applies at
// once. The standard's rules 2.7, 2.10 and 3.11: a rotation ends what the
// old token held, and a rights, owner or credential change ends the hold so a
// narrowed reader reconnects. A kind is kept only when it changes none of
// those for any session or key that may be held.
func TestEventKindEndsStreams(t *testing.T) {
	t.Parallel()
	want := map[account.EventKind]string{
		// The event names every session it ended or rotated.
		account.EventSessionRevoked:      "sessions",
		account.EventUserSessionsRevoked: "sessions",
		account.EventSessionsExpired:     "sessions",
		account.EventSteppedUp:           "sessions",
		account.EventBrowserForgotten:    "sessions",
		// One event per deleted key.
		account.EventKeyRevoked: "key",
		// The account itself is gone, disabled, or its rights changed.
		account.EventUserDisabled:        "user",
		account.EventUserDeleted:         "user",
		account.EventRegistrationExpired: "user",
		account.EventRightsChanged:       "user",
		account.EventRightsSynced:        "user",
		account.EventOwnerSet:            "user",
		account.EventProviderWithdrew:    "user", // its keys' holds too, where they rest
		account.EventOwnerRemoved:        "user",
		// A way to sign in changed, which may rotate the acting session, and the
		// event names only the user. It decides nothing about an API key, and
		// whoever replaces an API key does so on purpose.
		account.EventPasswordSet:                "user_but_keys",
		account.EventPasswordChanged:            "user_but_keys",
		account.EventPasswordRemoved:            "user_but_keys",
		account.EventPasskeyAdded:               "user_but_keys",
		account.EventPasskeyRemoved:             "user_but_keys",
		account.EventOIDCLinked:                 "user_but_keys",
		account.EventOIDCUnlinked:               "user_but_keys",
		account.EventTOTPAdded:                  "user_but_keys",
		account.EventTOTPReplaced:               "user_but_keys",
		account.EventTOTPRemoved:                "user_but_keys",
		account.EventRecoveryCodeIssued:         "user_but_keys",
		account.EventRecoveryCodeUsed:           "user_but_keys",
		account.EventRecoveryCodeReplaced:       "user_but_keys",
		account.EventSecondFactorReset:          "user_but_keys",
		account.EventTemporaryPasswordSet:       "user_but_keys",
		account.EventTemporaryPasswordWithdrawn: "user_but_keys",
		account.EventPasswordLinkUsed:           "user_but_keys",
		account.EventKeyMinted:                  "user",
		account.EventKeyRotated:                 "user",
		account.EventKeyRightsChanged:           "key",
		account.EventKeyPaused:                  "key",
		account.EventKeyResumed:                 "kept", // it was held by nobody
		// No held session, key, rights or deadline changes; a mode change's
		// forbidden sessions end through their own user_sessions_revoked.
		account.EventSignedIn:              "kept",
		account.EventSetupTokenIssued:      "kept",
		account.EventUserEnabled:           "kept",
		account.EventUserApproved:          "kept",
		account.EventAccountsRestored:      "kept", // no app runs while it is written
		account.EventAccountsReset:         "kept", // nobody is there
		account.EventUserCreated:           "kept",
		account.EventInviteIssued:          "kept",
		account.EventInviteRevoked:         "kept",
		account.EventUserRenamed:           "kept", // a name decides nothing
		account.EventAddressConfirmed:      "kept",
		account.EventPasswordLinkSent:      "kept", // anybody can cause it
		account.EventPasswordAttacked:      "kept", // anybody can cause it
		account.EventMethodLocked:          "kept",
		account.EventMethodReenabled:       "kept",
		account.EventSSOModeChanged:        "kept",
		account.EventTemporaryPasswordUsed: "kept",
		account.EventOIDCNotAdmitted:       "kept",
		account.EventSecondFactorFailed:    "kept",
	}
	kinds := account.EventKinds()
	for _, k := range kinds {
		t.Run(string(k), func(t *testing.T) {
			t.Parallel()
			w, listed := want[k]
			if !listed {
				t.Fatalf("%s is not classified here: decide from the rules which holds it ends", k)
			}
			right, classified := account.HoldScopeOf(k)
			if !classified {
				t.Errorf("%s's row leaves its hold right unclassified", k)
			}
			if right != w {
				t.Errorf("%s ends the %s holds, want %s", k, right, w)
			}
			if got := k.EndsStreams(); got != (w != "kept") {
				t.Errorf("%s.EndsStreams() = %t, want %t", k, got, w != "kept")
			}
		})
	}
	for k := range want {
		if !slices.Contains(kinds, k) {
			t.Errorf("%s is classified here but EventKinds() does not list it", k)
		}
	}
}

// TestUnclassifiedKindEndsUser checks the safe side for a kind access has
// no row for, such as an app's own: rule 2.10 forbids a hold outliving a
// change it was not told about, so such an event ends every hold of its
// user.
func TestUnclassifiedKindEndsUser(t *testing.T) {
	t.Parallel()
	k := account.EventKind("not_a_kind")
	if right, classified := account.HoldScopeOf(k); classified || right != "user" {
		t.Errorf("HoldScopeOf(%s) = %s, %t; want user, false", k, right, classified)
	}
	if !k.EndsStreams() {
		t.Errorf("%s.EndsStreams() = false, want true", k)
	}
}
