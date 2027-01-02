package signin_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/accesswire/signin"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/sqlitestore/settings"
	"github.com/cplieger/go/storewire/reachapi"
	"github.com/cplieger/go/storewire/settingsapi"
)

// The first setup saves the name it was opened by with the owner, and none
// where there is none, or where the browser and the app have two.
func TestFirstSetupSavesItsName(t *testing.T) {
	for name, tc := range map[string]struct {
		from opened
		want string
	}{
		"by_a_name":                {at(home), home},
		"by_a_name_and_a_port":     {at(home + ":8443"), home + ":8443"},
		"by_a_number":              {at("https://192.0.2.7:8443"), ""},
		"on_the_machine":           {at("https://localhost:8443"), ""},
		"by_a_word":                {at("https://nas"), ""},
		"a_proxy_hides_the_name":   {opened{home, "app:8080"}, ""},
		"a_proxy_hides_the_port":   {opened{home + ":8443", "notes.example.org"}, ""},
		"the_browser_says_nothing": {opened{"", "notes.example.org"}, ""},
		"not_over_https":           {opened{"http://notes.example.org", "notes.example.org"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := setUp(t, tc.from)
			r, err := w.set.Rules(t.Context(), nil)
			if err != nil || r.HTTPSOrigin != tc.want {
				t.Fatalf("the address is %q, %v; want %q", r.HTTPSOrigin, err, tc.want)
			}
			rp, on, err := w.accounts.RelyingParty(t.Context(), w.client(tc.from))
			if err != nil || on != (tc.want != "") || on && rp.ID != "notes.example.org" {
				t.Errorf("the relying party = %+v, %t, %v", rp, on, err)
			}
			// Another port of the same name is another origin.
			if _, on, err := w.accounts.RelyingParty(t.Context(), w.client(at("https://notes.example.org:9443"))); err != nil || on {
				t.Errorf("a passkey works on another port too: %t, %v", on, err)
			}
			if last := w.named[len(w.named)-1]; string(last.Address) != tc.want {
				t.Errorf("the app was told %q", last.Address)
			}
			if got := w.send(t, "admin", at(home), http.MethodGet, "/address", "", nil); !strings.Contains(got.raw, `"aliases":[]`) {
				t.Errorf("the page hears %s, want a list of further names", got.raw)
			}
		})
	}
}

// An address that is there outlives the accounts: whoever sets them up again
// under another name of the app moves nothing.
func TestSetupKeepsAnAddress(t *testing.T) {
	w := newWorld(t)
	for _, to := range []string{moved, home} {
		if _, err := w.set.SetAddress(t.Context(), w.accounts, to); err != nil {
			t.Fatal(err)
		}
	}
	w.setUpFrom(t, at(moved))
	if got := w.stored(t); got != home {
		t.Errorf("the address is %q, want it kept", got)
	}
}

// An owner saves, in their own session and after a recent full sign-in, and so does an API
// key they ticked it on. Everybody else changes nothing.
func TestWhoMaySave(t *testing.T) {
	for who, want := range map[string]string{
		"owner": "", "owner, old sign-in": "auth_recent_auth_required", "admin": "auth_right_required", "key": "auth_right_required", "key, sign-in": "", "": "auth_required",
	} {
		for section, value := range map[string]any{"/address": names(home, moved), "/stay": map[string]any{"trusted_days": 14, "other_ms": 3_600_000}, "/factors": map[string]any{"second_factor": false, "owner_passwords_only": true, "refuse_breached": false}} {
			w := setUp(t, at(home))
			tag, before := w.tag(t, section), w.dump(t)
			got := w.send(t, who, at(home), http.MethodPut, section, tag, value)
			switch {
			case want == "" && got.code != http.StatusOK:
				t.Errorf("%q saves %s: %d %v", who, section, got.code, got.body)
			case want != "" && (got.says() != want || w.dump(t) != before):
				t.Errorf("%q saves %s: %d %s, want %s and nothing changed", who, section, got.code, got.says(), want)
			}
		}
	}
}

// Every call of the page that changes, checks or sends something is an owner's, also one that
// is added later. A sign-in of a moment ago is not enough for anybody else, whatever else
// they may do.
func TestEveryChangeIsAnOwners(t *testing.T) {
	w := setUp(t, at(home))
	w.enter(t, "settings alone", w.person(t, "one@example.org", "settings"), time.Now())
	changes := slices.DeleteFunc(must(w.set.Adapter(w.accounts)).Endpoints, func(e httpwire.Endpoint) bool { return e.Method == http.MethodGet })
	if len(changes) < 7 {
		t.Errorf("%d calls, want four saves, an import, its check and the test mail", len(changes))
	}
	empty := func(who string, e *httpwire.Endpoint) reply {
		return w.sendBody(t, who, at(home), e.Method, strings.TrimPrefix(e.Path, "/signin"), "", "{}")
	}
	before := w.dump(t)
	for i := range changes {
		for _, who := range []string{"admin", "settings alone", "key"} {
			if got := empty(who, &changes[i]); got.code != http.StatusForbidden || got.says() != "auth_right_required" {
				t.Errorf("%q on %s = %d %s, want auth_right_required", who, changes[i].Name, got.code, got.says())
			}
		}
	}
	if w.dump(t) != before {
		t.Error("a refused call changed something")
	}
	w.send(t, "owner", at(home), http.MethodGet, "/address", "", nil) // so its page knows who is signed in
	for i := range changes {
		for _, who := range []string{"owner", "key, sign-in"} {
			if got := empty(who, &changes[i]); !slices.Contains([]string{"if_match_required", "settings_file_foreign", "to=required value=required"}, got.says()) {
				t.Errorf("%q on %s = %d %s, want it let in and refused for its empty body alone", who, changes[i].Name, got.code, got.says())
			}
		}
	}
}

// A program enters an address that no page is open at, and asks for a second factor
// without one of its own. What locks an owner out is refused it all the same, and so is a
// save that drops the name from before.
func TestAProgramSetsTheSignInUp(t *testing.T) {
	const number, key = "https://192.0.2.7", "key, sign-in"
	w := setUp(t, at(home))
	id := w.key(t, key, w.owner.ID, "settings", access.RightSignIn)
	put := func(section string, value any) reply {
		return w.send(t, key, at(number), http.MethodPut, section, w.tag(t, section), value)
	}
	if got := put("/address", names(moved)); got.says() != "value.aliases=address_old_name_missing" {
		t.Errorf("an address that drops the old one = %d %s, want it refused", got.code, got.says())
	}
	if got := put("/address", names(moved, home)); got.code != http.StatusOK || w.stored(t) != moved {
		t.Errorf("a new address = %d %s, stored %q", got.code, got.raw, w.stored(t))
	}
	if got := put("/factors", map[string]any{"second_factor": true, "owner_passwords_only": false, "refuse_breached": false}); got.says() != "value.second_factor=factors_yours_first" {
		t.Errorf("a second factor its person has not = %d %s, want it refused", got.code, got.says())
	}
	w.update(t, func(ctx context.Context, tx account.Tx) error {
		return tx.DeleteAPIKey(ctx, access.KeyRef{ID: id, UserID: w.owner.ID})
	})
	if got := put("/stay", map[string]any{"trusted_days": 14, "other_ms": 3_600_000}); got.code != http.StatusUnauthorized {
		t.Errorf("a revoked key = %d %s, want 401", got.code, got.raw)
	}
}

// The security log and the history say which key of a person changed what, and a save that
// changes nothing leaves no line.
func TestTheLogNamesTheKey(t *testing.T) {
	const key = "key, sign-in"
	w, r := setUp(t, at(home)), newRelay(t)
	id := w.key(t, key, w.owner.ID, "settings", access.RightSignIn)
	stay := map[string]any{"trusted_days": 14, "other_ms": 3_600_000}
	mail := map[string]any{"value": atHome(r.port()), "secrets": map[string]any{"password": "secret-1"}}
	after := func(who string) []string {
		w.send(t, who, at(home), http.MethodPut, "/stay", w.tag(t, "/stay"), stay)
		w.send(t, who, at(home), http.MethodPut, "/stay", w.tag(t, "/stay"), stay)
		w.sendBody(t, who, at(home), http.MethodPut, "/mail", w.tag(t, "/mail"), asJSON(t, mail))
		w.testMail(t, who, atHome(r.port()), "owner@example.org")
		page, err := w.accounts.SecurityLog(t.Context(), w.principal(t, "admin"), account.LogFilter{OldestFirst: true})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for i := range page.Entries {
			if e := &page.Entries[i]; strings.HasPrefix(string(e.Event.Kind), "signin.") {
				got = append(got, fmt.Sprintf("%s [%s] %s %d", e.Event.Kind, e.Detail, e.ActorUsername, e.Event.Actor.KeyID))
			}
		}
		return got
	}
	relayAt := fmt.Sprintf("127.0.0.1:%d (none)", r.port())
	want := []string{
		fmt.Sprintf("signin.stay_changed [other_ms, trusted_days] owner@example.org %d", id),
		fmt.Sprintf("signin.mail_changed [enabled, encryption, from, host, port, secrets.password] owner@example.org %d", id),
		fmt.Sprintf("signin.mail_tested [%s] owner@example.org %d", relayAt, id),
	}
	if got := after(key); !slices.Equal(got, want) {
		t.Errorf("the log has\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	stay["trusted_days"] = 21
	if got := after("owner"); len(got) < len(want)+2 || got[len(want)] != "signin.stay_changed [trusted_days] owner@example.org 0" {
		t.Errorf("the owner's own saves stand as\n%s", strings.Join(got, "\n"))
	}
	history := w.send(t, "admin", at(home), http.MethodGet, "/changes", "", nil)
	if !strings.Contains(history.raw, `"owner@example.org (API key `+key) || !strings.Contains(history.raw, `"owner@example.org"`) {
		t.Errorf("the history is %s, want the key beside its person, and the person alone", history.raw)
	}
}

// A key that ends while its save waits for the store changes nothing, though it was let in.
func TestAKeyEndsWhileItsSaveWaits(t *testing.T) {
	const name = "key, sign-in"
	for how, end := range map[string]func(context.Context, account.Tx, access.KeyRef) error{
		"revoked": func(ctx context.Context, tx account.Tx, ref access.KeyRef) error { return tx.DeleteAPIKey(ctx, ref) },
		"paused": func(ctx context.Context, tx account.Tx, ref access.KeyRef) error {
			return tx.UpdateAPIKeyUse(ctx, ref, access.KeyUse{Rights: []string{"settings", access.RightSignIn}, Paused: true})
		},
		"its_right_taken": func(ctx context.Context, tx account.Tx, ref access.KeyRef) error {
			return tx.UpdateAPIKeyUse(ctx, ref, access.KeyUse{Rights: []string{"settings"}})
		},
		"its_secret_replaced": func(ctx context.Context, tx account.Tx, ref access.KeyRef) error {
			k, _, err := tx.APIKeyByID(ctx, ref.ID)
			if err != nil {
				return err
			}
			next := must(access.GenerateAPIKey("no_"))
			return tx.UpdateAPIKeySecret(ctx, ref, access.KeySecret{KeyHash: next.Hash, KeyPrefix: next.DisplayPrefix, KeySuffix: next.DisplaySuffix, PreviousHash: k.KeyHash, PreviousUntil: time.Now().Add(time.Hour)})
		},
		"its_person_no_owner": func(ctx context.Context, tx account.Tx, ref access.KeyRef) error {
			u, _, err := tx.UserByID(ctx, ref.UserID)
			if err != nil {
				return err
			}
			u.Owner = false
			return tx.UpdateUser(ctx, u)
		},
	} {
		t.Run(how, func(t *testing.T) {
			w, r := setUp(t, at(home)), newRelay(t)
			ref := access.KeyRef{ID: w.key(t, name, w.owner.ID, "settings", access.RightSignIn), UserID: w.owner.ID}
			got := w.behind(t, name, func(ctx context.Context, tx account.Tx) error { return end(ctx, tx, ref) }, w.fortnight(t, name))
			if got.says() != "auth_right_required" {
				t.Errorf("the save says %d %s, want auth_right_required, which only the check inside the write answers", got.code, got.says())
			}
			w = setUp(t, at(home))
			ref = access.KeyRef{ID: w.key(t, name, w.owner.ID, "settings", access.RightSignIn), UserID: w.owner.ID}
			test := asJSON(t, map[string]any{"value": atHome(r.port()), "to": "owner@example.org"})
			got = w.behind(t, name, func(ctx context.Context, tx account.Tx) error { return end(ctx, tx, ref) }, func() reply {
				return w.sendBody(t, name, at(home), http.MethodPost, "/mail/test", "", test)
			})
			if r.mu.Lock(); got.says() != "auth_right_required" || len(r.mails) != 0 {
				t.Errorf("the test mail says %d %s, and %d went out, want auth_right_required and none", got.code, got.says(), len(r.mails))
			}
			r.mu.Unlock()
			if now := w.send(t, "admin", at(home), http.MethodGet, "/stay", "", nil); now.body["value"].(map[string]any)["trusted_days"] == 14.0 {
				t.Error("the save went through")
			}
		})
	}
}

// An address is saved only from the page it names, and no save shuts the door it
// came through.
func TestAddress(t *testing.T) {
	const number = "https://192.0.2.7"
	hidden := opened{moved, "app:8080"}
	for name, tc := range map[string]struct {
		has  signin.Address // empty: the address of the setup alone
		from opened
		to   map[string]any
		want string // what the save answers, empty for saved
	}{
		"another_name_beside_it":         {from: at(home), to: names(home, moved)},
		"moved_from_the_new_name":        {has: signin.Address{Address: home, Aliases: signin.Origins{moved}}, from: at(moved), to: names(moved, home)},
		"typed_at_the_old_name":          {from: at(home), to: names(moved, home), want: "value.address=address_opened_elsewhere"},
		"by_a_number":                    {from: at(number), to: names(moved, home), want: "value.address=address_opened_elsewhere"},
		"the_old_name_left_out":          {has: signin.Address{Address: home, Aliases: signin.Origins{moved}}, from: at(moved), to: names(moved), want: "value.aliases=address_old_name_missing"},
		"a_proxy_hides_the_name":         {from: hidden, to: names(moved, home, "https://app"), want: "value.address=address_hidden_by_proxy"},
		"taken_away_behind_a_number":     {from: opened{home, "192.0.2.7"}, to: names("", home), want: "value.address=address_needs_number"},
		"left_out_behind_a_number":       {has: signin.Address{Address: home, Aliases: signin.Origins{moved}}, from: opened{moved, "192.0.2.7"}, to: names(home), want: "value.aliases=address_shuts_this_page"},
		"the_proxys_own_name_left_out":   {has: signin.Address{Address: home, Aliases: signin.Origins{"https://app"}}, from: opened{home, "app"}, to: names(home), want: "value.aliases=address_shuts_this_page"},
		"taken_away_by_a_name":           {from: at(home), to: names("", home), want: "value.address=address_needs_number"},
		"taken_away_by_a_number":         {from: at(number), to: names("", home)},
		"the_name_of_this_page_left_out": {has: signin.Address{Address: home, Aliases: signin.Origins{moved}}, from: at(moved), to: names(home), want: "value.aliases=address_shuts_this_page"},
		"a_name_left_out_from_another":   {has: signin.Address{Address: home, Aliases: signin.Origins{moved}}, from: at(home), to: names(home)},
		"no_https":                       {from: at(home), to: names(home, "http://notes.example.org"), want: "value.aliases[0]=pattern"},
		"not_as_a_browser_writes_it":     {from: at(home), to: names(home, "https://Pages.example.net/"), want: "value.aliases[0]=pattern"},
		"a_slash_behind_the_address":     {from: at(home), to: names(moved+"/", home), want: "value.address=pattern"},
		"an_address_without_https":       {from: at(home), to: names("http://notes.example.org", home), want: "value.address=pattern"},
		"a_word_as_the_address":          {from: at(home), to: names("notes", home), want: "value.address=pattern"},
		"a_number_as_the_address":        {from: at(number), to: names(number, home), want: "value.address=pattern"},
		"the_machine_as_the_address":     {from: at("https://localhost"), to: names("https://localhost", home), want: "value.address=pattern"},
		"twice":                          {from: at(home), to: names(home, moved, moved), want: "value.aliases[1]=duplicate"},
		"the_address_twice":              {from: at(home), to: names(home, home), want: "value.aliases[0]=duplicate"},
	} {
		t.Run(name, func(t *testing.T) {
			w := setUp(t, at(home))
			if tc.has.Address != "" {
				if got, _ := w.save(t, at(home), "/address", tc.has); got.code != http.StatusOK {
					t.Fatalf("the save before = %d %v", got.code, got.body)
				}
			}
			before := w.stored(t)
			got, check := w.save(t, tc.from, "/address", tc.to)
			if tc.want != "" {
				if got.code != http.StatusBadRequest || got.says() != tc.want || w.stored(t) != before {
					t.Errorf("the save = %d %s, want 400 %s", got.code, got.says(), tc.want)
				}
				if check.code != http.StatusOK || check.says() != tc.want {
					t.Errorf("the check before it = %d %v, want the same refusal", check.code, check.body)
				}
				return
			}
			if got.code != http.StatusOK || w.stored(t) != tc.to["address"] {
				t.Fatalf("the save = %d %v", got.code, got.body)
			}
			r, err := w.set.Rules(t.Context(), nil)
			if err != nil || len(r.Origins) != len(tc.to["aliases"].([]string)) {
				t.Errorf("the rules have %v beside it, %v", r.Origins, err)
			}
			if last := w.named[len(w.named)-1]; string(last.Address) != tc.to["address"] || len(last.Aliases) != len(r.Origins) {
				t.Errorf("the app was told %+v", last)
			}
		})
	}
}

// A move warns of the passkeys that stop and of whoever has no other way in.
func TestMovingWarns(t *testing.T) {
	w := setUp(t, at(home))
	if got, _ := w.save(t, at(home), "/address", names(home, moved)); got.code != http.StatusOK {
		t.Fatalf("the save before = %d %v", got.code, got.body)
	}
	warns := func() []string {
		t.Helper()
		got := w.send(t, "owner", at(moved), http.MethodPost, "/address/check", "", names(moved, home))
		var out []string
		all, _ := got.body["warnings"].([]any)
		for _, x := range all {
			if m, ok := x.(map[string]any); ok {
				out = append(out, fmt.Sprintf("%v %v", m["code"], m["count"]))
			}
		}
		if got.code != http.StatusOK {
			t.Errorf("the check = %d %v", got.code, got.body)
		}
		return out
	}
	w.tag(t, "/address")
	if got := warns(); len(got) != 0 {
		t.Errorf("with no passkeys: %v", got)
	}
	w.passkey(t, w.owner, "notes.example.org")
	if got := warns(); !slices.Equal(got, []string{"address_passkeys_stop 1"}) {
		t.Errorf("with the owner's passkey: %v", got)
	}
	w.passkey(t, w.person(t, "kim@example.org"), "notes.example.org")
	if got := warns(); !slices.Equal(got, []string{"address_passkeys_stop 2", "address_people_locked_out 1"}) {
		t.Errorf("with somebody who has a passkey alone: %v", got)
	}
}

// A session that ends while its save waits for the file saves nothing.
func TestASessionEndsWhileItsSaveWaits(t *testing.T) {
	for name, end := range map[string]func(ctx context.Context, tx account.Tx, owner *access.User) error{
		"signed_out": func(ctx context.Context, tx account.Tx, owner *access.User) error {
			_, err := tx.DeleteUserSessions(ctx, owner.ID, "")
			return err
		},
		"owner_no_more": func(ctx context.Context, tx account.Tx, owner *access.User) error {
			u, _, err := tx.UserByID(ctx, owner.ID)
			if err != nil {
				return err
			}
			u.Owner = false
			return tx.UpdateUser(ctx, u)
		},
		"left_alone": func(context.Context, account.Tx, *access.User) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			w := setUp(t, at(home))
			got := w.behind(t, "owner", func(ctx context.Context, tx account.Tx) error { return end(ctx, tx, w.owner) }, w.fortnight(t, "owner"))
			if want := map[string]string{"signed_out": "auth_recent_auth_required", "owner_no_more": "auth_right_required"}[name]; want != "" && got.says() != want {
				t.Errorf("the save says %s, want %s, which only the check inside the write answers", got.says(), want)
			}
			now := w.send(t, "admin", at(home), http.MethodGet, "/stay", "", nil)
			saved := now.body["value"].(map[string]any)["trusted_days"] == 14.0
			if want := name == "left_alone"; saved != want || (got.code == http.StatusOK) != want {
				t.Errorf("the save = %d %s, saved %t; want %t", got.code, got.says(), saved, want)
			}
		})
	}
}

// A save whose answer was lost is sent once more: the same session gets it
// again and changes nothing, another one is told that the page is old.
func TestALostAnswer(t *testing.T) {
	w := setUp(t, at(home))
	tag := w.tag(t, "/address")
	if got := w.send(t, "owner", at(home), http.MethodPut, "/address", tag, names(home, moved)); got.code != http.StatusOK {
		t.Fatalf("the save = %d %v", got.code, got.body)
	}
	saved := w.dump(t)
	if got := w.send(t, "owner", at(home), http.MethodPut, "/address", tag, names(home, moved)); got.code != http.StatusOK || w.dump(t) != saved {
		t.Errorf("once more = %d %s", got.code, got.says())
	}
	// The cookie changes at a new sign-in from the same session, and it is still
	// the same session.
	is, err := w.accounts.StepUpPassword(t.Context(), w.client(at(home)), w.principal(t, "owner"), masked.NewSecret(pass), "")
	if err != nil {
		t.Fatal(err)
	}
	w.tokens["owner"] = is.Token.Reveal()
	saved = w.dump(t)
	if got := w.send(t, "owner", at(home), http.MethodPut, "/address", tag, names(home, moved)); got.code != http.StatusOK || w.dump(t) != saved {
		t.Errorf("once more under another cookie = %d %s", got.code, got.says())
	}
	if got := w.send(t, "owner elsewhere", at(home), http.MethodPut, "/address", tag, names(home, moved)); got.says() != "stale_version" || w.dump(t) != saved {
		t.Errorf("from another session = %d %s", got.code, got.says())
	}
}

// The times of a stay reach the sessions, and a number that is no time is
// refused.
func TestStay(t *testing.T) {
	w := setUp(t, at(home))
	if got := w.set.Timeouts(); got != (access.SessionTimeouts{Idle: access.DefaultIdleTimeout, TrustedIdle: access.DefaultTrustedIdleTimeout}) {
		t.Errorf("at first %+v, want access's own", got)
	}
	for _, v := range []map[string]any{{"trusted_days": 0, "other_ms": 1_800_000}, {"trusted_days": 7, "other_ms": 59_999}, {"trusted_days": 36_501, "other_ms": 1_800_000}, {"trusted_days": 7, "other_ms": int64(3_153_600_000_001)}} {
		if got, _ := w.save(t, at(home), "/stay", v); got.code != http.StatusBadRequest {
			t.Errorf("%v = %d %s", v, got.code, got.says())
		}
	}
	for _, ms := range []int64{60_000, 60_001, 3_153_600_000_000} {
		if got, _ := w.save(t, at(home), "/stay", map[string]any{"trusted_days": 14, "other_ms": ms}); got.code != http.StatusOK || w.set.Timeouts().Idle != time.Duration(ms)*time.Millisecond {
			t.Errorf("%d ms = %d %s, and %s counts", ms, got.code, got.says(), w.set.Timeouts().Idle)
		}
	}
	if got, _ := w.save(t, at(home), "/stay", map[string]any{"trusted_days": 14, "other_ms": 3_600_000}); got.code != http.StatusOK {
		t.Fatalf("the save = %d %v", got.code, got.body)
	}
	want := access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 14 * 24 * time.Hour}
	if got := w.set.Timeouts(); got != want {
		t.Fatalf("the times are %+v, want %+v as soon as the save is answered", got, want)
	}
	w.tag(t, "/stay") // a request is what puts another time into force
	if got := w.authn.Timeouts(); got != want {
		t.Errorf("the sessions go by %+v, want %+v", got, want)
	}
}

// warned is the warnings of a check, each with its count.
func warned(r reply) (out []string) {
	all, _ := r.body["warnings"].([]any)
	for _, x := range all {
		if m, ok := x.(map[string]any); ok {
			out = append(out, fmt.Sprintf("%v %v", m["code"], m["count"]))
		}
	}
	return out
}

// What people need to sign in is an owner's to set: a save warns of whom it leaves
// out, and refuses what would leave out an owner.
func TestFactors(t *testing.T) {
	w := setUp(t, at(home))
	hash := w.owner.PasswordHash
	person := func(name string) *access.User {
		u := &access.User{Username: name, Enabled: true, PasswordHash: hash, CreatedAt: time.Now()}
		w.update(t, func(ctx context.Context, tx account.Tx) error { return tx.CreateUser(ctx, u) })
		return u
	}
	person("kim@example.org")
	w.passkey(t, person("lou@example.org"), "notes.example.org")

	alone := map[string]any{"second_factor": false, "owner_passwords_only": true, "refuse_breached": false}
	got, check := w.save(t, at(home), "/factors", alone)
	if got.code != http.StatusOK || !slices.Equal(warned(check), []string{"factors_people_locked_out 1"}) {
		t.Errorf("passwords for the owner alone = %d %v, warned %v; want it saved, and kim counted who has nothing else", got.code, got.body, warned(check))
	}
	if r := must(w.set.Rules(t.Context(), nil)); !r.OwnerPasswordsOnly || r.RequireSecondFactor {
		t.Errorf("the app goes by %+v, want passwords for the owner alone", r)
	}

	named := account.PasswordChange{Current: masked.NewSecret(pass), Password: masked.NewSecret("Notes-notes-Notes")}
	_, err := w.accounts.SetPassword(t.Context(), w.client(at(home)), w.principal(t, "owner"), named)
	if pe, ok := errors.AsType[*access.PasswordError](err); !ok || pe.Reason != access.PasswordContainsForbiddenWord {
		t.Errorf("a password of nothing but the app's name = %v, want it refused as a forbidden word", err)
	}
	both := map[string]any{"second_factor": true, "owner_passwords_only": true, "refuse_breached": false}
	refused := func(why, code string) {
		t.Helper()
		before := w.dump(t)
		got, check := w.save(t, at(home), "/factors", both)
		if field := `{"path":"value.second_factor","code":"` + code + `"`; got.code != http.StatusBadRequest || !strings.Contains(got.raw, field) || !strings.Contains(check.raw, code) || w.dump(t) != before {
			t.Errorf("a second factor for everybody while %s = %d %s, checked %s; want %s from both and nothing changed", why, got.code, got.raw, check.raw, code)
		}
	}
	refused("the owner has none", "factors_yours_first")
	w.passkey(t, w.owner, "notes.example.org")
	refused("the owner has none that works by a number", "factors_owner_needs_one")
	begun := must(w.accounts.BeginTOTP(t.Context(), w.client(at(home)), w.principal(t, "owner")))
	if _, err := w.accounts.FinishTOTP(t.Context(), w.client(at(home)), w.principal(t, "owner"), account.TOTPFinish{Ticket: begun.Ticket, Code: codeFor(t, begun.Text)}); err != nil {
		t.Fatal(err)
	}
	got, check = w.save(t, at(home), "/factors", both)
	if got.code != http.StatusOK || !slices.Equal(warned(check), []string{"factors_sign_in_again <nil>"}) {
		t.Errorf("a second factor for everybody = %d %v, warned %v; want it saved, and said that people sign in again", got.code, got.body, warned(check))
	}
	r := must(w.set.Rules(t.Context(), nil))
	if !r.RequireSecondFactor {
		t.Errorf("the app goes by %+v, want a second factor for everybody", r)
	}
	if !slices.Contains(r.ForbiddenWords, "notes") || !slices.Contains(r.ForbiddenWords, "Notes") {
		t.Errorf("a password is held against %q, want the app's name and title among them", r.ForbiddenWords)
	}
}

// Whether a leaked password is refused is an owner's to say: off at first, and in force
// with the save.
func TestLeakedPasswords(t *testing.T) {
	w := setUp(t, at(home))
	if r := must(w.set.Rules(t.Context(), nil)); r.Breach != account.BreachOff {
		t.Errorf("at first the app asks outside: %v", r.Breach)
	}
	if got, _ := w.save(t, at(home), "/factors", map[string]any{"second_factor": false, "owner_passwords_only": false, "refuse_breached": true}); got.code != http.StatusOK {
		t.Fatalf("the save = %d %s", got.code, got.raw)
	}
	if r := must(w.set.Rules(t.Context(), nil)); r.Breach != account.BreachFailOpen {
		t.Errorf("after the save the mode is %v, want leaked passwords refused, and none held back while the service is away", r.Breach)
	}
	set := must(signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings"}))
	if _, err := set.Adapter(w.accounts); err == nil || !strings.Contains(err.Error(), "Breach") {
		t.Errorf("Adapter of an app that forgot the client = %v, want it named", err)
	}
	if _, err := signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings", Rules: account.Rules{Breach: account.BreachFailOpen}}); err == nil {
		t.Error("Config.Rules with Breach was taken")
	}
}

// A save is judged by what the one before it left, also in the moment when the app
// does not go by that yet.
func TestASaveIsJudgedByWhatIsStored(t *testing.T) {
	move := func(w *world) func() {
		return func() { must(w.set.SetAddress(t.Context(), w.accounts, moved)) }
	}
	t.Run("on_the_page", func(t *testing.T) {
		w := setUp(t, at(home))
		w.passkey(t, w.owner, "notes.example.org") // of the old address, so it is no second factor any more
		w.set.Lag(w.stop, w.db, move(w))
		got := w.send(t, "owner", at(moved), http.MethodPut, "/factors", w.tag(t, "/factors"), map[string]any{"second_factor": true, "owner_passwords_only": false, "refuse_breached": false})
		if got.code != http.StatusBadRequest || !strings.Contains(got.raw, "factors_yours_first") {
			t.Errorf("a second factor for everybody = %d %s, want factors_yours_first", got.code, got.raw)
		}
	})
	t.Run("on_the_server", func(t *testing.T) {
		w := setUp(t, at(home))
		w.passkey(t, w.person(t, "lou@example.org"), strings.TrimPrefix(moved, "https://"))
		w.set.Lag(w.stop, w.db, move(w))
		if takes := must(w.set.SetAddress(t.Context(), w.accounts, "https://third.example.net")); takes.Passkeys != 1 {
			t.Errorf("the next address takes %d passkeys, want the one of the address before", takes.Passkeys)
		}
	})
}

// The first setup of an app as it is at first: a second factor belongs to it, and
// the name it was opened by becomes the address.
func TestTheFirstSetup(t *testing.T) {
	for name, tc := range map[string]struct {
		from opened
		want string
	}{"by_a_name": {at(home), home}, "by_a_number": {at("https://192.0.2.7"), ""}} {
		t.Run(name, func(t *testing.T) {
			w := newApp(t)
			c := w.client(tc.from)
			token := must(w.accounts.IssueSetupToken(t.Context(), account.OutOfBand("test"), 0))
			out := must(w.accounts.SetupWithPassword(t.Context(), c, account.SetupPassword{Username: "owner@example.org", Password: masked.NewSecret(pass), Token: token}))
			if out.Pending == nil || out.Pending.Next != account.NextEnrol {
				t.Fatalf("the setup = %+v, want it to ask for a second factor", out)
			}
			shown := must(w.accounts.PendingTOTPBegin(t.Context(), c, out.Pending.Ticket))
			done := must(w.accounts.PendingTOTPFinish(t.Context(), c, out.Pending.Ticket, codeFor(t, shown.Text)))
			if done.SignedIn.User == nil || !done.SignedIn.User.Owner {
				t.Fatalf("the end of the setup = %+v, want the owner signed in", done)
			}
			w.settle(t)
			if r := w.saved(t); r.HTTPSOrigin != tc.want || !r.RequireSecondFactor || r.OwnerPasswordsOnly {
				t.Errorf("after it the app goes by %q, second factor %t, passwords for owners alone %t; want %q, true, false", r.HTTPSOrigin, r.RequireSecondFactor, r.OwnerPasswordsOnly, tc.want)
			}
		})
	}
}

// A write reads what is saved when it runs, whether or not the app goes by it
// yet, and a read outside of one what the app goes by.
func TestRulesInAWrite(t *testing.T) {
	w := setUp(t, at(home))
	undo := errors.New("the test's end")
	err := w.db.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
		if _, err := tx.ExecContext(ctx, "delete from settings_sections where name = 'address'"); err != nil {
			return err
		}
		in, err := w.set.Rules(ctx, accessdb.In(tx))
		if err != nil || in.HTTPSOrigin != "" {
			t.Errorf("in the write %q, %v; want none", in.HTTPSOrigin, err)
		}
		if out, err := w.set.Rules(ctx, nil); err != nil || out.HTTPSOrigin != home {
			t.Errorf("outside of it %q, %v", out.HTTPSOrigin, err)
		}
		return undo
	})
	if !errors.Is(err, undo) {
		t.Fatal(err)
	}
}

// Settings that cannot be read stop every sign-in and end no session, and they
// are read again until they can be.
func TestSettingsThatCannotBeRead(t *testing.T) {
	w := setUp(t, at(home))
	stay := w.set.Timeouts()
	rename := func(from, to string, say bool) {
		t.Helper()
		if err := w.db.Save(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
			if _, err := tx.ExecContext(ctx, "alter table "+from+" rename to "+to); err != nil {
				return err
			}
			if !say {
				return nil
			}
			_, err := tx.Changed(ctx, "settings.address")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(broken bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, err := w.set.Rules(t.Context(), nil); (err != nil) == broken {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("waited in vain for broken = %t", broken)
			}
		}
	}
	rename("settings_sections", "settings_away", true)
	wait(true)
	if _, err := w.accounts.PasswordLogin(t.Context(), w.client(at(home)), account.Credentials{Username: "owner@example.org", Password: masked.NewSecret(pass)}); !errors.Is(err, access.ErrAuthBackend) {
		t.Errorf("a sign-in = %v, want ErrAuthBackend", err)
	}
	if w.set.Timeouts() != stay {
		t.Errorf("the times are %+v, want them kept", w.set.Timeouts())
	}
	rename("settings_away", "settings_sections", false) // nobody says so: the set tries again by itself
	wait(false)
}

// What a hand or a later version has put into the file, and this one cannot read,
// counts as the stricter side. An address that is none keeps nobody out.
func TestValuesThatCannotBeRead(t *testing.T) {
	stayed := access.SessionTimeouts{Idle: 30 * time.Minute, TrustedIdle: 7 * 24 * time.Hour}
	for name, c := range map[string]struct {
		section, body, invalid string
		second, ownersOnly     bool
		address                string
		aliases                []string
		stay                   access.SessionTimeouts
	}{
		"who may use a password":  {"factors", `{"second_factor":false,"owner_passwords_only":"yes"}`, "value.owner_passwords_only", false, true, home, nil, stayed},
		"the second factor":       {"factors", `{"second_factor":1,"owner_passwords_only":false}`, "value.second_factor", true, false, home, nil, stayed},
		"who asks outside":        {"factors", `{"second_factor":false,"owner_passwords_only":false,"refuse_breached":"no"}`, "value.refuse_breached", false, false, home, nil, stayed},
		"all of the factors":      {"factors", `[false,false]`, "value", true, true, home, nil, stayed},
		"an address of a number":  {"address", `{"address":7,"aliases":["` + moved + `"]}`, "value.address", false, false, "", []string{moved}, stayed},
		"an address that is none": {"address", `{"address":"notes","aliases":["` + moved + `"]}`, "value.address", false, false, "", []string{moved}, stayed},
		"a number as the address": {"address", `{"address":"https://192.0.2.7","aliases":[]}`, "value.address", false, false, "", nil, stayed},
		"a further name":          {"address", `{"address":"` + home + `","aliases":["` + moved + `","http://a.example.org"]}`, "value.aliases[1]", false, false, home, []string{moved}, stayed},
		"no time":                 {"stay", `{"trusted_days":0,"other_ms":-5}`, "value.other_ms", false, false, home, nil, stayed},
		"too long a time":         {"stay", `{"trusted_days":213504,"other_ms":18446744073710}`, "value.other_ms", false, false, home, nil, stayed},
	} {
		t.Run(name, func(t *testing.T) {
			w := setUp(t, at(home))
			w.put(t, c.section, c.body)
			r, err := w.set.Rules(t.Context(), nil)
			if err != nil || r.RequireSecondFactor != c.second || r.OwnerPasswordsOnly != c.ownersOnly || r.HTTPSOrigin != c.address || !slices.Equal(r.Origins, c.aliases) {
				t.Errorf("the rules are second factor %t, owners only %t, %q, %q, %v", r.RequireSecondFactor, r.OwnerPasswordsOnly, r.HTTPSOrigin, r.Origins, err)
			}
			if err := w.db.Read(t.Context(), func(ctx context.Context, tx *sqlitestore.Tx) error {
				a, err := w.set.Address(ctx, tx)
				if string(a.Address) != c.address || len(a.Aliases) != len(c.aliases) {
					t.Errorf("the address inside a save is %+v", a)
				}
				return err
			}); err != nil {
				t.Error(err)
			}
			if want := strings.Contains(c.body, "refuse_breached") || strings.HasPrefix(c.body, "["); (r.Breach == account.BreachFailOpen) != want {
				t.Errorf("a leaked password is looked for: %t, want %t", r.Breach == account.BreachFailOpen, want)
			}
			if got := w.set.Timeouts(); got != c.stay {
				t.Errorf("the times are %+v, want %+v", got, c.stay)
			}
			if _, err := w.accounts.PasswordLogin(t.Context(), w.client(at(home)), account.Credentials{Username: "owner@example.org", Password: masked.NewSecret(pass)}); (err != nil) != c.second { // they have none
				t.Errorf("the owner's sign-in with a password alone = %v", err)
			}
			got := w.send(t, "admin", at(home), http.MethodGet, "/"+c.section, "", nil)
			if !strings.Contains(fmt.Sprint(got.body["invalid"]), "path:"+c.invalid) {
				t.Errorf("the page hears %v, want %s in it", got.body["invalid"], c.invalid)
			}
		})
	}
}

// An address that is none stands in the way of no new one, from the page, from the
// server and in the first setup.
func TestAnAddressInPlaceOfNone(t *testing.T) {
	const broken = `{"address":"notes","aliases":["also none","` + home + `","` + home + `"]}`
	w := setUp(t, at(home))
	w.put(t, "address", broken)
	if got, _ := w.save(t, at(moved), "/address", names(moved, home)); got.code != http.StatusOK || w.stored(t) != moved {
		t.Errorf("from the page = %d %s, stored %q", got.code, got.says(), w.stored(t))
	}
	// What is none and stays as it is hinders no save of the rest.
	w.put(t, "address", `{"address":"notes","aliases":[]}`)
	if got, _ := w.save(t, at("https://192.0.2.7"), "/address", names("notes", home)); got.code != http.StatusOK || w.stored(t) != "" {
		t.Errorf("a further name beside it = %d %s, stored %q", got.code, got.says(), w.stored(t))
	}
	w.put(t, "address", `{"address":"","aliases":["http://a.example.org"]}`)
	if got, _ := w.save(t, at(moved), "/address", names(moved, "http://a.example.org")); got.code != http.StatusOK || w.stored(t) != moved {
		t.Errorf("a new address beside one = %d %s, stored %q", got.code, got.says(), w.stored(t))
	}
	if got, _ := w.save(t, at(moved), "/address", names(moved, "http://b.example.org")); got.code == http.StatusOK || !strings.HasPrefix(got.says(), "value.aliases[0]=") {
		t.Errorf("a new name that is none = %d %s, want it refused at its field", got.code, got.says())
	}
	w.put(t, "address", broken)
	if _, err := w.set.SetAddress(t.Context(), w.accounts, moved); err != nil || w.stored(t) != moved {
		t.Errorf("from the server = %v, stored %q", err, w.stored(t))
	}
	if last := w.named[len(w.named)-1]; last.Address != moved || !slices.Equal(last.Aliases, signin.Origins{home}) {
		t.Errorf("the names are %+v, want the one that is a name kept", last)
	}
	if got := w.send(t, "admin", at(home), http.MethodGet, "/address", "", nil); got.body["invalid"] != nil {
		t.Errorf("the page still hears %v", got.body["invalid"])
	}
	const number = "https://192.0.2.7"
	w.put(t, "address", `{"address":"`+number+`","aliases":[]}`)
	if _, err := w.set.SetAddress(t.Context(), w.accounts, number); !isField(err) {
		t.Errorf("a number that is stored already = %v, want it refused at its field", err)
	}
	w.put(t, "address", `{"address":7,"aliases":["`+home+`"]}`)
	if _, err := w.set.SetAddress(t.Context(), w.accounts, ""); err != nil {
		t.Errorf("none in place of what nobody can read = %v", err)
	}
	if got, err := w.set.Conditions(t.Context()); err != nil || len(got) != 0 {
		t.Errorf("after it Conditions = %+v, %v; want none", got, err)
	}
	for _, body := range []string{broken, `[]`, `null`, `{`} { // the last three are nothing that anybody can read
		w.put(t, "address", body)
		if _, err := w.set.SetAddress(t.Context(), w.accounts, moved); err != nil || w.stored(t) != moved {
			t.Errorf("%s: from the server = %v, stored %q", body, err, w.stored(t))
		}
		fresh := newWorld(t)
		fresh.put(t, "address", body)
		fresh.setUpFrom(t, at(home))
		if got := fresh.stored(t); got != home {
			t.Errorf("%s: after the first setup %q, want the name it was opened by", body, got)
		}
	}
}

// What a new address takes from people is counted by the factors in force, also
// where nobody can read them.
func TestAMoveUnderFactorsThatCannotBeRead(t *testing.T) {
	const broken = `{"second_factor":false,"owner_passwords_only":"yes"}`
	w := setUp(t, at(home))
	lou := &access.User{Username: "lou@example.org", Enabled: true, PasswordHash: w.owner.PasswordHash, CreatedAt: time.Now()}
	w.update(t, func(ctx context.Context, tx account.Tx) error { return tx.CreateUser(ctx, lou) })
	w.passkey(t, lou, "notes.example.org")
	if got, err := w.set.Conditions(t.Context()); err != nil || len(got) != 0 {
		t.Errorf("Conditions = %+v, %v; want none", got, err)
	}
	w.put(t, "factors", broken)
	if got, err := w.set.Conditions(t.Context()); err != nil || len(got) != 1 || got[0].Code != settings.CondInvalid || got[0].ID != "factors" {
		t.Errorf("Conditions = %+v, %v; want the factors as invalid", got, err)
	}
	w.tag(t, "/address")
	if got := w.send(t, "owner", at(moved), http.MethodPost, "/address/check", "", names(moved, home)); !slices.Contains(warned(got), "address_people_locked_out 1") {
		t.Errorf("the page warns of %v, want lou, whose password does not count", warned(got))
	}
	if takes, err := w.set.SetAddress(t.Context(), w.accounts, moved); err != nil || takes != (account.RulesImpact{Passkeys: 1, LockedOut: 1}) {
		t.Errorf("from the server = %+v, %v; want lou locked out", takes, err)
	}
}

// The way back from the server.
func TestSetAddress(t *testing.T) {
	w := setUp(t, at(home))
	w.passkey(t, w.person(t, "kim@example.org"), "notes.example.org")
	if _, err := w.set.SetAddress(t.Context(), w.accounts, "https://192.0.2.7"); !isField(err) || w.stored(t) != home {
		t.Errorf("a number = %v", err)
	}
	takes, err := w.set.SetAddress(t.Context(), w.accounts, moved)
	if err != nil || takes != (account.RulesImpact{Passkeys: 1, LockedOut: 1}) {
		t.Errorf("another name = %+v, %v", takes, err)
	}
	if last := w.named[len(w.named)-1]; last.Address != moved || !slices.Equal(last.Aliases, signin.Origins{home}) {
		t.Errorf("the names are %+v, want the old one kept", last)
	}
	if !slices.Equal(w.landed, []signin.Origin{moved}) {
		t.Errorf("Landed ran at %q, want it once, with the new address in force", w.landed)
	}
	if _, err := w.set.SetAddress(t.Context(), w.accounts, home); err != nil {
		t.Errorf("back again = %v", err)
	}
	if last := w.named[len(w.named)-1]; last.Address != home || !slices.Equal(last.Aliases, signin.Origins{moved}) {
		t.Errorf("the names are %+v, want each once", last)
	}
	if _, err := w.set.SetAddress(t.Context(), w.accounts, ""); err != nil {
		t.Errorf("none = %v", err)
	}
	if last := w.named[len(w.named)-1]; last.Address != "" || !slices.Equal(last.Aliases, signin.Origins{moved, home}) {
		t.Errorf("the names are %+v, want both kept", last)
	}
	page, err := w.accounts.SecurityLog(t.Context(), w.principal(t, "admin"), account.LogFilter{OldestFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for i := range page.Entries {
		if e := &page.Entries[i]; e.Event.Kind == "signin.address_changed" {
			lines = append(lines, e.Event.Actor.OutOfBand+": "+e.Detail)
		}
	}
	if want := []string{"server: address, aliases", "server: address, aliases", "server: address, aliases"}; !slices.Equal(lines, want) {
		t.Errorf("the security log has %q, want %q", lines, want)
	}
	w.stuck = errors.New("the ports are busy")
	_, err = w.set.SetAddress(t.Context(), w.accounts, home)
	if e, ok := errors.AsType[interface {
		error
		Saved() bool
	}](err); !ok || !e.Saved() || !errors.Is(err, w.stuck) || w.stored(t) != home {
		t.Errorf("an address that the app does not go by yet = %v, stored %q; want it to say that it is saved", err, w.stored(t))
	}
}

// Where account refuses the rules that would follow, nothing is saved: here a
// stored mode that sends people through a login service the app does not have.
func TestAnAddressThatAccountRefuses(t *testing.T) {
	w := setUp(t, at(home))
	w.update(t, func(ctx context.Context, tx account.Tx) error { return tx.SetSSOMode(ctx, account.SSOForLinked) })
	if _, err := w.set.SetAddress(t.Context(), w.accounts, moved); !errors.Is(err, account.ErrRulesInvalid) || w.stored(t) != home {
		t.Errorf("from the server = %v, stored %q", err, w.stored(t))
	}
	if got, _ := w.save(t, at("https://192.0.2.7"), "/address", names("", home)); got.code == http.StatusOK || w.stored(t) != home {
		t.Errorf("from the page = %d %s, stored %q", got.code, got.says(), w.stored(t))
	}
}

// A file of settings from another installation changes neither the address nor
// the times: what it says is offered.
func TestAFileOfAnotherInstallation(t *testing.T) {
	other, w := setUp(t, at(moved)), setUp(t, at(home))
	if got, _ := other.save(t, at(moved), "/stay", map[string]any{"trusted_days": 30, "other_ms": 36_000_000}); got.code != http.StatusOK {
		t.Fatalf("the save there = %d %v", got.code, got.body)
	}
	if got, _ := other.save(t, at(moved), "/factors", map[string]any{"second_factor": false, "owner_passwords_only": true, "refuse_breached": false}); got.code != http.StatusOK {
		t.Fatalf("the save there = %d %v", got.code, got.body)
	}
	file := other.send(t, "admin", at(moved), http.MethodGet, "/export", "", nil)
	if file.code != http.StatusOK {
		t.Fatalf("the export = %d %v", file.code, file.body)
	}
	w.tag(t, "/stay")
	if got := w.sendBody(t, "owner", at(home), http.MethodPost, "/import", "", file.raw); got.code != http.StatusOK {
		t.Fatalf("the import = %d %v", got.code, got.body)
	}
	for section, is := range map[string]map[string][2]any{"/address": {"address": {home, moved}}, "/stay": {"trusted_days": {7.0, 30.0}, "other_ms": {1_800_000.0, 36_000_000.0}}, "/factors": {"owner_passwords_only": {false, true}}} {
		got := w.send(t, "admin", at(home), http.MethodGet, section, "", nil)
		value, _ := got.body["value"].(map[string]any)
		offered, _ := got.body["offered"].(map[string]any)
		for k, v := range is {
			if value[k] != v[0] || offered[k] != v[1] {
				t.Errorf("%s: %v, offered %v; want its own kept and the file's offered", section, value, offered)
			}
		}
	}
}

// A section that somebody else may save does not belong onto this page.
func TestASectionForOthers(t *testing.T) {
	w := newWorld(t)
	extra := func(right string) error {
		type proxies struct {
			Count signin.Days `json:"count"`
		}
		section := &settings.Section[proxies]{Name: "reach", Local: true, Default: func() proxies { return proxies{Count: 1} }}
		set := must(signin.New(signin.Config{
			App: "notes", Title: "Notes", ReadRight: "settings", Sections: []settings.Definition{section},
			Rows: []settingsapi.Row{&settingsapi.Section[proxies, settingsapi.NoSecrets]{Section: section, SaveRight: right}},
		}))
		_ = set.Breach()
		_, err := set.Adapter(w.accounts)
		return err
	}
	if err := extra(""); err != nil {
		t.Errorf("an owner's section = %v", err)
	}
	if err := extra("settings"); err == nil {
		t.Error("a section that everybody with the right saves was taken")
	}
}

// TestTheProxiesOfTheApp: storewire's section for them stands on this page in every app, saved
// by an owner alone.
func TestTheProxiesOfTheApp(t *testing.T) {
	w := newWorld(t)
	reach := must(reachapi.New(&reachapi.Config{
		File: func() (*sqlitestore.DB, error) { return w.db, nil },
		Save: accesswire.SignInAccess(),
	}))
	set := must(signin.New(signin.Config{
		App: "notes", Title: "Notes", ReadRight: "settings", Landed: reach.Apply,
		Sections: []settings.Definition{reach.Definition()}, Rows: []settingsapi.Row{reach.Row()},
	}))
	_ = set.Breach()
	adapter, err := set.Adapter(w.accounts)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	for i := range adapter.Endpoints {
		if n := adapter.Endpoints[i].Name; strings.HasPrefix(n, "signin.reach.") {
			calls = append(calls, n)
		}
	}
	slices.Sort(calls)
	if want := []string{"signin.reach.get", "signin.reach.save"}; !slices.Equal(calls, want) {
		t.Errorf("the calls are %q, want %q", calls, want)
	}
}

// TestBesideTheAppsOwnSettings: an app has settings of its own, and one table takes both.
func TestBesideTheAppsOwnSettings(t *testing.T) {
	w := newWorld(t)
	type Look struct {
		Dark bool `json:"dark"`
	}
	look := &settings.Section[Look]{Name: "look", Default: func() Look { return Look{} }}
	own := settingsapi.Set{
		Name: "settings", Settings: must(settings.New("notes_look", nil, httpwire.FieldsRefused, look)), File: func() (*sqlitestore.DB, error) { return w.db, nil }, Who: func(context.Context) string { return "" },
		Read: httpwire.Access{Class: httpwire.Scoped, Schemes: []string{accesswire.SchemeSession, accesswire.SchemeKey}, Scope: "settings"},
		Save: httpwire.Access{Class: httpwire.Scoped, Schemes: []string{accesswire.SchemeSession, accesswire.SchemeKey}, Scope: "settings"},
		May:  func(context.Context, string) bool { return true },
		Rows: []settingsapi.Row{&settingsapi.Section[Look, settingsapi.NoSecrets]{Section: look, Title: "Look"}},
	}
	adapter := must(w.set.Adapter(w.accounts, own))
	if _, err := w.table(adapter); err != nil {
		t.Fatalf("one table with both = %v", err)
	}
	if all := w.set.Settings(); all == own.Settings || all.Part().Name != w.set.Part().Name {
		t.Error("Settings is not the set whose tables Part names")
	}
	names := map[string]bool{}
	for i := range adapter.Endpoints {
		names[adapter.Endpoints[i].Name] = true
	}
	for _, want := range []string{"settings.look.get", "settings.look.save", "signin.address.get", "signin.address.save"} {
		if !names[want] {
			t.Errorf("%s is missing", want)
		}
	}
}

// The command on the server keeps to the same number of names as the page.
func TestSetAddressWithAFullList(t *testing.T) {
	w := setUp(t, at(home))
	full := signin.Address{Address: home}
	for i := range 32 {
		full.Aliases = append(full.Aliases, signin.Origin(fmt.Sprintf("https://n%d.example.org", i)))
	}
	if got, _ := w.save(t, at(home), "/address", full); got.code != http.StatusOK {
		t.Fatalf("32 further names = %d %s", got.code, got.says())
	}
	if _, err := w.set.SetAddress(t.Context(), w.accounts, moved); !isField(err) || w.stored(t) != home {
		t.Errorf("one more = %v", err)
	}
	if _, err := w.set.SetAddress(t.Context(), w.accounts, string(full.Aliases[3])); err != nil || w.stored(t) != string(full.Aliases[3]) {
		t.Errorf("one of them as the address = %v", err)
	}
}

func isField(err error) bool {
	_, is := errors.AsType[errcode.FieldErrors](err)
	return is
}

// A set is read before it answers, and an app cannot set by itself what follows
// from the address.
func TestNew(t *testing.T) {
	set := must(signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings"}))
	if _, err := set.Rules(t.Context(), nil); err == nil {
		t.Error("a set that is not open answers rules")
	}
	for name, cfg := range map[string]signin.Config{
		"no_app": {Title: "Notes", ReadRight: "settings"}, "no_title": {App: "notes", ReadRight: "settings"}, "no_right": {App: "notes", Title: "Notes"},
		"an_address": {App: "notes", Title: "Notes", ReadRight: "settings", Rules: account.Rules{HTTPSOrigin: home}},
		"a_factor":   {App: "notes", Title: "Notes", ReadRight: "settings", Rules: account.Rules{RequireSecondFactor: true}},
	} {
		if _, err := signin.New(cfg); err == nil {
			t.Errorf("%s: New = nil, want a refusal", name)
		}
	}
}
