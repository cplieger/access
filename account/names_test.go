package account_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
)

// nameWorld is one user with a full session, a passkey and an API key, each
// holding a stored name a row can overwrite.
type nameWorld struct {
	f   *fixture
	u   *access.User
	pr  access.Principal
	pk  access.PasskeyCredential
	key access.Key
}

func newNameWorld(t *testing.T) *nameWorld {
	t.Helper()
	rp := newRP(t)
	f := newFixture(t, keyOptions(options{edit: func(c *account.Config) {
		c.Passkeys = webauthn.Method(func() *webauthn.RelyingParty { return rp })
	}}, nil))
	u := mustUser(t, f.mem, "alice", access.RoleUser)
	return &nameWorld{
		f: f, u: u, pr: f.sessionPrincipal(t, u, time.Now()),
		pk: addPasskey(t, f.mem, u, rpID), key: seedKey(t, f.mem, u.ID, "Agent", time.Time{}),
	}
}

func (w *nameWorld) passkeyName(t *testing.T) string {
	t.Helper()
	for _, k := range passkeysOf(t, w.f.mem, w.u.ID) {
		if k.ID == w.pk.ID {
			return k.Name
		}
	}
	t.Fatalf("passkey %d is gone", w.pk.ID)
	return ""
}

// keyLabels returns the labels of every key w's user holds, by ID.
func (w *nameWorld) keyLabels(t *testing.T) map[int64]string {
	t.Helper()
	keys, err := w.f.mem.ListAPIKeysByUserID(t.Context(), w.u.ID)
	if err != nil {
		t.Fatalf("ListAPIKeysByUserID: %v", err)
	}
	labels := make(map[int64]string, len(keys))
	for _, k := range keys {
		labels[k.ID] = k.Label
	}
	return labels
}

// nameField is one operation that writes a human-facing name. set writes
// text and answers the written row's ID (0 when the field has none);
// stored reads the field as the store holds it.
type nameField struct {
	set      func(t *testing.T, w *nameWorld, text string) (int64, error)
	stored   func(t *testing.T, w *nameWorld, id int64) (string, bool)
	name     string
	field    string
	limit    int
	required bool
}

func nameFields() []nameField {
	return []nameField{
		{
			name: "display_name", field: account.TextFieldDisplayName, limit: 128,
			set: func(t *testing.T, w *nameWorld, text string) (int64, error) {
				_, err := w.f.svc.UpdateProfile(t.Context(), w.pr, text)
				return 0, err
			},
			stored: func(t *testing.T, w *nameWorld, _ int64) (string, bool) {
				return storedUser(t, w.f.mem, w.u.ID).DisplayName, true
			},
		},
		{
			name: "session_label", field: account.TextFieldLabel, limit: 64,
			set: func(t *testing.T, w *nameWorld, text string) (int64, error) {
				return 0, w.f.svc.RenameSession(t.Context(), w.pr, account.SessionLabel{ID: w.pr.SessionID, Label: text})
			},
			stored: func(t *testing.T, w *nameWorld, _ int64) (string, bool) {
				return storedSession(t, w.f.mem, w.u.ID, w.pr.SessionID).Label, true
			},
		},
		{
			name: "passkey_name", field: account.TextFieldLabel, limit: 128,
			set: func(t *testing.T, w *nameWorld, text string) (int64, error) {
				return 0, w.f.svc.RenamePasskey(t.Context(), w.pr, w.pk.ID, text)
			},
			stored: func(t *testing.T, w *nameWorld, _ int64) (string, bool) { return w.passkeyName(t), true },
		},
		{
			name: "key_label_create", field: account.TextFieldLabel, limit: 128, required: true,
			set: func(t *testing.T, w *nameWorld, text string) (int64, error) {
				created, err := w.f.svc.CreateAPIKey(t.Context(), account.OutOfBand("admin-socket"), w.u.ID, account.NewKey{Label: text, Scopes: []string{"read"}})
				return created.Key.ID, err
			},
			stored: func(t *testing.T, w *nameWorld, id int64) (string, bool) {
				label, ok := w.keyLabels(t)[id]
				return label, ok
			},
		},
		{
			name: "key_label_rename", field: account.TextFieldLabel, limit: 128, required: true,
			set: func(t *testing.T, w *nameWorld, text string) (int64, error) {
				return w.key.ID, w.f.svc.RenameAPIKey(t.Context(), w.pr, w.key.ID, text)
			},
			stored: func(t *testing.T, w *nameWorld, id int64) (string, bool) {
				label, ok := w.keyLabels(t)[id]
				return label, ok
			},
		},
	}
}

// TestNamesFollowRFC8266 checks every write of a human-facing name against
// RFC 8266 §2.3's Nickname enforcement: the mapped form is stored, a
// disallowed code point is refused, and an input that maps to empty clears
// an optional field and refuses a required one.
func TestNamesFollowRFC8266(t *testing.T) {
	t.Parallel()
	type row struct {
		name, in, want, reason string
	}
	rows := func(f nameField) []row {
		emptyWant, emptyReason := "", ""
		if f.required {
			emptyReason = account.ReasonEmpty
		}
		return []row{
			{name: "RFC 8266 §2.1 rule 2b leading and trailing spaces are removed", in: "  Alice  ", want: "Alice"},
			{name: "RFC 8266 §2.1 rule 4 NFKC folds fullwidth letters", in: "\uff26\uff55\uff4c\uff4c", want: "Full"},
			{name: "RFC 8266 §2.3 the limit counts the enforced form", in: "  " + strings.Repeat("\u00e9", f.limit) + "  ", want: strings.Repeat("\u00e9", f.limit)},
			{name: "RFC 8266 §2.3 one code point over the limit", in: strings.Repeat("\u00e9", f.limit+1), reason: account.ReasonTooLong},
			{name: "RFC 8266 §2.1 rule 2b spaces only map to empty", in: "   ", want: emptyWant, reason: emptyReason},
			{name: "RFC 8264 §9.13 variation selector U+FE0F in a heart emoji", in: "Alice \u2764\ufe0f", reason: account.ReasonDisallowedCharacter},
			{name: "RFC 8264 §9.13 variation selector in the rainbow flag", in: "\U0001F3F3\uFE0F\u200D\U0001F308", reason: account.ReasonDisallowedCharacter},
			{name: "RFC 8264 §9.8 joiners between the emoji of a family", in: "\U0001F468\u200D\U0001F469\u200D\U0001F467", reason: account.ReasonDisallowedCharacter},
			{name: "RFC 8264 §9.13 bidi override U+202E", in: "lap\u202etop", reason: account.ReasonDisallowedCharacter},
			{name: "RFC 8264 §9.13 zero width space U+200B", in: "lap\u200btop", reason: account.ReasonDisallowedCharacter},
			{name: "RFC 8264 §9.12 line feed", in: "lap\ntop", reason: account.ReasonDisallowedCharacter},
			{name: "RFC 3629 §3 invalid UTF-8", in: "lap\xfftop", reason: account.ReasonDisallowedCharacter},
			{name: "RFC 8264 §9.15 an emoji is a symbol", in: "Alice \U0001F600", want: "Alice \U0001F600"},
			{name: "RFC 8264 §9.15 a skin tone modifier is a symbol", in: "\U0001F44D\U0001F3FD", want: "\U0001F44D\U0001F3FD"},
			{name: "RFC 8264 §9.8 a joiner after a virama passes RFC 5892 Appendix A.2", in: "\u0915\u094d\u200d\u0937", want: "\u0915\u094d\u200d\u0937"},
		}
	}
	for _, f := range nameFields() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range rows(f) {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					w := newNameWorld(t)
					before, _ := f.stored(t, w, w.key.ID)
					id, err := f.set(t, w, tc.in)
					if tc.reason != "" {
						te, ok := errors.AsType[*account.TextError](err)
						if !ok || *te != (account.TextError{Field: f.field, Reason: tc.reason}) {
							t.Fatalf("set(%q) = %v, want TextError{%s, %s}", tc.in, err, f.field, tc.reason)
						}
						if after, _ := f.stored(t, w, w.key.ID); after != before {
							t.Errorf("a refused name changed the stored value from %q to %q", before, after)
						}
						if n := len(w.keyLabels(t)); n != 1 {
							t.Errorf("keys after the refusal = %d, want the seeded one", n)
						}
						return
					}
					if err != nil {
						t.Fatalf("set(%q) = %v, want nil", tc.in, err)
					}
					if got, ok := f.stored(t, w, id); !ok || got != tc.want {
						t.Errorf("set(%q) stored %q (found %t), want %q", tc.in, got, ok, tc.want)
					}
				})
			}
		})
	}
}

// TestKeyLabelUniquenessComparesTheEnforcedForm checks that a new key label
// is compared in its RFC 8266 §2.3 enforced form with the labels as stored.
func TestKeyLabelUniquenessComparesTheEnforcedForm(t *testing.T) {
	t.Parallel()
	oob := account.OutOfBand("admin-socket")
	t.Run("RFC 8266 §2.1 a padded label is the stored label", func(t *testing.T) {
		t.Parallel()
		w := newNameWorld(t)
		seedKey(t, w.f.mem, w.u.ID, "Alice", time.Time{})
		if _, err := w.f.svc.CreateAPIKey(t.Context(), oob, w.u.ID, account.NewKey{Label: "  Alice ", Scopes: []string{"read"}}); !errors.Is(err, account.ErrKeyLabelTaken) {
			t.Errorf("CreateAPIKey(%q) beside a stored %q = %v, want ErrKeyLabelTaken", "  Alice ", "Alice", err)
		}
		if err := w.f.svc.RenameAPIKey(t.Context(), w.pr, w.key.ID, " alice"); !errors.Is(err, account.ErrKeyLabelTaken) {
			t.Errorf("RenameAPIKey(%q) beside a stored %q = %v, want ErrKeyLabelTaken", " alice", "Alice", err)
		}
	})
	t.Run("RFC 8266 §2.1 rule 4 a stored label is compared as stored", func(t *testing.T) {
		t.Parallel()
		w := newNameWorld(t)
		seedKey(t, w.f.mem, w.u.ID, "\uff21lice", time.Time{})
		created, err := w.f.svc.CreateAPIKey(t.Context(), oob, w.u.ID, account.NewKey{Label: "\uff21lice", Scopes: []string{"read"}})
		if err != nil {
			t.Fatalf("CreateAPIKey(%q) beside a stored legacy %q = %v, want nil", "\uff21lice", "\uff21lice", err)
		}
		if got := w.keyLabels(t)[created.Key.ID]; got != "Alice" {
			t.Errorf("stored label = %q, want %q", got, "Alice")
		}
	})
}

// TestGuardStoredNamesReadBackAsStored pins that the name rule binds a write
// only: a value already stored with a character the rule now refuses reads
// back unchanged.
func TestGuardStoredNamesReadBackAsStored(t *testing.T) {
	t.Parallel()
	const legacy = "Alice \u2764\ufe0f"
	w := newNameWorld(t)
	ctx := t.Context()
	u := storedUser(t, w.f.mem, w.u.ID)
	u.DisplayName = legacy
	if err := w.f.mem.UpdateUser(ctx, u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if err := w.f.mem.UpdateSessionLabel(ctx, access.SessionRef{ID: w.pr.SessionID, UserID: w.u.ID}, legacy); err != nil {
		t.Fatalf("UpdateSessionLabel: %v", err)
	}
	if err := w.f.mem.RenamePasskey(ctx, access.PasskeyRef{ID: w.pk.ID, UserID: w.u.ID}, legacy); err != nil {
		t.Fatalf("RenamePasskey: %v", err)
	}
	key := seedKey(t, w.f.mem, w.u.ID, legacy, time.Time{})

	me, err := w.f.svc.Me(ctx, w.pr)
	if err != nil || me.User.DisplayName != legacy {
		t.Errorf("Me = %q, %v; want the display name %q", me.User.DisplayName, err, legacy)
	}
	sessions, err := w.f.svc.Sessions(ctx, w.pr)
	if err != nil || !hasSessionLabel(sessions, w.pr.SessionID, legacy) {
		t.Errorf("Sessions = %+v, %v; want session %s labelled %q", sessions, err, w.pr.SessionID, legacy)
	}
	passkeys, err := w.f.svc.Passkeys(ctx, w.pr)
	if err != nil || len(passkeys) != 1 || passkeys[0].Credential.Name != legacy {
		t.Errorf("Passkeys = %+v, %v; want one named %q", passkeys, err, legacy)
	}
	keys, err := w.f.svc.APIKeys(ctx, w.pr)
	if err != nil || !hasKeyLabel(keys, key.ID, legacy) {
		t.Errorf("APIKeys = %+v, %v; want key %d labelled %q", keys, err, key.ID, legacy)
	}
}

func hasSessionLabel(sessions []access.Session, id, label string) bool {
	for i := range sessions {
		if sessions[i].ID == id {
			return sessions[i].Label == label
		}
	}
	return false
}

func hasKeyLabel(keys []access.Key, id int64, label string) bool {
	for i := range keys {
		if keys[i].ID == id {
			return keys[i].Label == label
		}
	}
	return false
}
