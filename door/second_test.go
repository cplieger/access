package door_test

import (
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/door"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/core/sealed"
)

func (w *world) step(b obj) *answer {
	w.t.Helper()
	return w.call(visitor{}, "POST", "/api/sign-in", b)
}

func needs(t *testing.T, a *answer, want ...door.SignInNeed) {
	t.Helper()
	a.ok(nil)
	if a.In || a.cookie != "" || !slices.Equal(a.Needed, want) {
		t.Fatalf("got %s and cookie %q, want it to need %v", a.raw, a.cookie, want)
	}
}

func TestThePasswordAloneLetsNobodyIn(t *testing.T) {
	w := newWorld(t)
	w.first()
	b := obj{"name": "ann", "password": password("ann")}
	needs(t, w.step(b), door.NeedSecondFactor)
	b["second_factor"] = "000000"
	w.step(b).no("wrong_second_factor")
	b["second_factor"] = w.saved["ann"][:len(w.saved["ann"])-1] + "?"
	w.step(b).no("wrong_second_factor")
	right := w.code("ann")
	b["second_factor"], b["password"] = right, password("eve")
	w.step(b).no("wrong_sign_in") // the password comes first
	b["password"] = password("ann")
	if !w.step(b).ok(nil).In {
		t.Error("both factors were not enough")
	}
	w.step(b).no("wrong_second_factor") // no code works twice
}

// A new person has no account that works before they have a second factor.
func TestJoiningNeedsASecondFactor(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	var made door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&made)
	b := obj{"name": "bob", "password": made.Code, "new_password": password("bob")}
	a := w.step(b)
	needs(t, a, door.NeedNewSecondFactor)
	if w.person(made.Person).Joined {
		t.Error("joined without a second factor")
	}
	other := w.step(b) // begun twice: each secret goes with its own ticket
	mixed := w.enrol("bob", other.Enrolment)
	mixed["ticket"] = a.Enrolment.Ticket
	b["new_second_factor"] = mixed
	w.step(b).no("wrong_second_factor")
	b["new_second_factor"] = obj{"ticket": "x", "code": "000000"}
	w.step(b).no("new_second_factor.ticket:invalid")

	enrolled := w.enrol("bob", a.Enrolment)
	w.later(15 * time.Minute)
	enrolled["code"] = w.code("bob")
	b["new_second_factor"] = enrolled
	w.step(b).no("enrolment_over")

	b["new_second_factor"] = w.enrol("bob", w.step(obj{"name": "bob", "password": made.Code, "new_password": password("bob")}).Enrolment)
	if a := w.step(b).ok(nil); !a.In || a.RecoveryCode == "" {
		t.Errorf("not in, or no recovery code: %s", a.raw)
	}
}

// An enrolment belongs to the person it was made for.
func TestAnEnrolmentIsOnePersons(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	var bob, tim door.CodeMade
	w.call(ann, "POST", "/api/people", obj{"name": "bob"}).ok(&bob)
	w.call(ann, "POST", "/api/people", obj{"name": "tim"}).ok(&tim)
	bobs := w.step(obj{"name": "bob", "password": bob.Code, "new_password": password("bob")}).Enrolment
	w.step(obj{"name": "tim", "password": tim.Code, "new_password": password("tim"), "new_second_factor": w.enrol("bob", bobs)}).no("new_second_factor.ticket:invalid")
}

func TestTheSavedCodeReplacesALostApp(t *testing.T) {
	w := newWorld(t)
	old, _ := w.first()
	saved := w.saved["ann"]
	b := obj{"name": "ann", "password": password("ann"), "second_factor": saved}
	a := w.step(b)
	needs(t, a, door.NeedNewSecondFactor)
	w.call(old, "GET", "/api/me", nil).ok(nil) // nothing has changed yet
	b["new_second_factor"] = w.enrol("ann", a.Enrolment)
	a = w.step(b).ok(nil)
	if !a.In || a.RecoveryCode == "" || a.RecoveryCode == saved {
		t.Fatalf("after the saved code: %s", a.raw)
	}
	w.call(old, "GET", "/api/me", nil).no("sign_in_needed")
	w.step(obj{"name": "ann", "password": password("ann"), "second_factor": saved}).no("wrong_second_factor")
	if !slices.Contains(w.log(), "recovery_code.used") {
		t.Error("the log does not say that the saved code was used")
	}
}

func TestAOneTimeCodeReplacesTheSecondFactorOnlyWhenToldTo(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	_, id := w.add(ann, "bob")
	var made door.CodeMade
	code := "/api/people/" + itoa(id) + "/code"
	w.call(ann, "POST", code, obj{}).ok(&made)
	b := obj{"name": "bob", "password": made.Code, "new_password": password("new bob")}
	needs(t, w.step(b), door.NeedSecondFactor)
	b["second_factor"] = w.code("bob")
	if !w.step(b).ok(nil).In {
		t.Error("code and second factor were not enough")
	}
	w.call(ann, "POST", code, obj{"second_factor": true}).ok(&made)
	needs(t, w.step(obj{"name": "bob", "password": made.Code}), door.NeedNewPassword, door.NeedNewSecondFactor)
}

func TestChangingOnesOwnSecondFactor(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	other := visitor{cookie: w.signIn(visitor{}, "ann", password("ann"), "").ok(nil).cookie}
	again := func() { w.t.Helper(); ann.cookie = w.signIn(ann, "ann", password("ann"), "").ok(nil).cookie }
	w.call(ann, "POST", "/api/me/authenticator", nil).no("fresh_sign_in_needed")
	again()
	before := w.apps["ann"]
	var e door.Enrolment
	w.call(ann, "POST", "/api/me/authenticator", nil).ok(&e)
	w.call(ann, "PUT", "/api/me/authenticator", obj{"ticket": e.Ticket, "code": totp.Code(before, totp.Step(w.now()))}).no("wrong_second_factor")
	first := w.saved["ann"]
	var s door.SavedCode
	w.call(ann, "PUT", "/api/me/authenticator", w.enrol("ann", &e)).ok(&s)
	w.call(other, "GET", "/api/me", nil).no("sign_in_needed")
	w.call(ann, "POST", "/api/me/recovery-code", nil).no("fresh_sign_in_needed")
	again()
	second := s.RecoveryCode
	w.call(ann, "POST", "/api/me/recovery-code", nil).ok(&s)
	b := obj{"name": "ann", "password": password("ann")}
	for _, old := range []string{first, second} {
		b["second_factor"] = old
		w.step(b).no("wrong_second_factor")
	}
	b["second_factor"] = s.RecoveryCode
	needs(t, w.step(b), door.NeedNewSecondFactor)
}

// With another key the stored secret cannot be read. The second factor stays
// demanded; only a code that replaces it lets the person in.
func TestAnUnreadableSecretStaysDemanded(t *testing.T) {
	w := newWorld(t)
	_, id := w.first()
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.sealer = sealed.NewEphemeral()
	w.open()
	b := obj{"name": "ann", "password": password("ann")}
	needs(t, w.step(b), door.NeedSecondFactor)
	b["second_factor"] = w.code("ann")
	w.step(b).no("wrong_second_factor")
	var made door.CodeMade
	w.call(server, "POST", "/api/people/"+itoa(id)+"/code", obj{"second_factor": true}).ok(&made)
	if !w.signIn(visitor{}, "ann", made.Code, password("ann")).ok(nil).In {
		t.Error("the code from the server did not let her in")
	}

	if _, err := door.Open(t.Context(), door.Options{Path: w.path + "2", App: "trial", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}); err == nil {
		t.Error("opened without a key")
	}
}

// An app whose secret cannot be read is no reason to give the passkey up.
func TestAnUnreadableAppIsNoWayIn(t *testing.T) {
	w := newWorld(t)
	ann, _ := w.first()
	d := accesstest.NewPasskeyDevice(t)
	_, k := w.addPasskey(ann, "ann", d)
	if err := w.d.Close(); err != nil {
		t.Fatal(err)
	}
	w.sealer = sealed.NewEphemeral()
	w.open()
	v := visitor{cookie: w.step(obj{"passkey": w.touch(d)}).ok(nil).cookie}
	v.cookie = w.call(v, "POST", "/api/sign-in", obj{"passkey": w.touch(d)}).ok(nil).cookie
	w.call(v, "DELETE", "/api/me/passkeys/"+itoa(k.ID), nil).no("last_way_in")
}
