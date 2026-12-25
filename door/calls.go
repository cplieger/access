package door

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// NoSession answers a sign-out sent with a key.
var NoSession = api.Code{Name: "no_session", Status: 409, About: "A key is not signed in, so it cannot sign out. Withdraw it instead."}

// Me is the caller: a person, a key of theirs, or a command on the server.
type Me struct {
	// The person; left out for the server.
	Person int64  `json:"person,omitempty"`
	Key    int64  `json:"key,omitempty"` // The key, when one was sent.
	Name   string `json:"name"`
	Shown  string `json:"shown"`
	// A key never is, whoever it belongs to.
	Admin bool     `json:"admin"`
	Holds []string `json:"holds"` // What the caller may do now, by name.
	// They have an authenticator app.
	SecondFactor bool `json:"second_factor"`
	Service      bool `json:"service"` // They sign in with the login service.
	// Then the sign-in ends if nobody does anything more; null without one.
	SignInEnds *time.Time `json:"sign_in_ends"`
	// Until then sensitive changes do not ask for the sign-in once more;
	// null when the next one does, or when none is ever asked for.
	FreshUntil *time.Time `json:"fresh_until"`
}

// Permission is one thing somebody can be allowed.
type Permission struct {
	Name  string `json:"name"`
	About string `json:"about"`
	// A key must have it chosen by name, and is then refused unencrypted.
	Grave      bool `json:"grave"`
	Fresh      bool `json:"fresh"`       // Before a change a person signs in once more, unless they just did.
	PeopleOnly bool `json:"people_only"` // No key can hold it.
	GivePeople bool `json:"give_people"` // The caller may give it to a person.
	GiveKeys   bool `json:"give_keys"`   // The caller may give it to a key.
}

// PermissionList is the app's whole list.
type PermissionList struct {
	Items []Permission `json:"items"`
}

// LogLine is one line of the security log.
type LogLine struct {
	ID     int64     `json:"id"`
	When   time.Time `json:"when"`
	What   string    `json:"what"` // Such as person.added; new ones may come.
	By     Maker     `json:"by"`
	From   string    `json:"from,omitempty"`   // The address of a sign-in.
	Person int64     `json:"person,omitempty"` // Whom it is about.
	Key    int64     `json:"key,omitempty"`
	Name   string    `json:"name,omitempty"` // Of that person or key, as it was then.
	// Who acted, as they were called then: the person, and the key when one
	// was used.
	ByName string `json:"by_name,omitempty"`
	ByKey  string `json:"by_key,omitempty"`
	// What somebody or a key may do since then, and what no more.
	Gained []string `json:"gained,omitempty"`
	Lost   []string `json:"lost,omitempty"`
	// Whose key it was before somebody took it over.
	WasPerson int64  `json:"was_person,omitempty"`
	WasName   string `json:"was_name,omitempty"`
}

type logPage struct{ api.Page }

// GuardCodes are the refusals Guard has beside api's own. Every call that is
// not public can get them: api.Config's GuardCodes.
func GuardCodes() []api.Code {
	return []api.Code{NotSetUp, TwoCredentials, TooStrongForHTTP}
}

// FieldCodes are the words door has for a faulty field, beside api's own,
// with what each means: for api.Config's FieldCodes.
func FieldCodes() map[string]string {
	return map[string]string{
		"after_the_key_that_makes_it": "A key ends no later than the key that makes it.",
		"common":                      "Too many people use this password.",
		"contains_forbidden_word":     "The password is little more than the app's name.",
		"contains_username":           "The password is little more than the name.",
		"in_the_past":                 "This time is over.",
		"invalid":                     "It has characters or a form that cannot be used here.",
		"is_grave":                    "A grave permission is given to a key in the list grave.",
		"is_not_grave":                "This permission is not grave: give it in the list holds.",
		"needs_site":                  "The app has to know its own https address first.",
		"no_login_service":            "This cannot be a login service: an https address, a client and a name are needed.",
		"shorter_than_elsewhere":      "On named networks people stay signed in at least as long as elsewhere.",
		"no_network":                  "A network looks like 192.168.1.0/24, and is not the whole internet.",
		"holds_nothing":               "This key could do nothing. Name at least one permission: here, or under grave if it is a grave one.",
		"inherits_from_themself":      "The keys would go to the person who is removed. Take them over for somebody else first.",
		"not_held_above":              "The key it came from does not hold this. Give it to that one first, or take this one over.",
		"not_for_keys":                "No key can hold this permission.",
		"not_wanted":                  "It is asked for only after a one-time code.",
		"not_yours":                   "Only the server names somebody else.",
		"secret_needed":               "Send the secret again.",
		"stands_alone":                "A passkey without a name needs nothing beside it.",
		"too_long":                    "It is too long.",
		"too_many_generations":        "Too many keys stand above this one.",
		"too_short":                   "It is too short.",
		"unknown_permission":          "The app has no such permission.",
	}
}

// Calls is the sign-in's part of an app's API.
func (d *Door) Calls() []api.Call {
	giving := []api.Code{MoreThanYouHold}
	row := func(name, method, path, needs, about string, h api.Handler, codes ...api.Code) api.Call {
		return api.Call{Name: name, Method: method, Path: path, Needs: needs, About: about, Codes: codes, Handle: h}
	}
	with := func(more ...api.Code) []api.Code { return append(slices.Clone(giving), more...) }
	calls := []api.Call{
		row("session.ways", "GET", "/api/sign-in", api.Public, "Says in which ways one can sign in here.", api.Do(d.ways)),
		row("session.service", "POST", "/api/sign-in/service", api.Public, "Begins a sign-in with the login service: answers where the browser goes.", api.Do(d.serviceStart), NoService, ServiceDown, ServiceFailed, WrongSignIn, AdminNeedsOwn),
		row("session.service_return", "GET", servicePath, api.Public, "Takes the browser back from the login service and leads to a page. A failure stands there as ?sign_in= and its code.", api.Do(d.serviceBack)),
		row("me.service_link", "POST", "/api/me/service", rights.OwnSignIn, "Begins to connect your account at the login service: answers where the browser goes.", api.Do(d.serviceLink), NoService, ServiceDown, ServiceFailed),
		row("me.service_unlink", "DELETE", "/api/me/service", rights.OwnSignIn, "Ends the connection with your account at the login service.", api.Do(d.serviceUnlink), LastWayIn, LastSecondFactor, NotLinked),
		row("session.start", "POST", "/api/sign-in", api.Public, "Signs a person in, or says what is still needed. Sent again while signed in, it opens ten minutes in which sensitive changes do not ask.", api.Do(d.signIn), WrongSignIn, UseService, WrongSecond, WrongPasskey, NoPasskeys, EnrolmentOver, Busy),
		row("session.passkey", "POST", "/api/sign-in/passkey", api.Public, "Begins a sign-in with a passkey: answers what the browser needs.", api.Do(d.passkeyAsk), NoPasskeys),
		row("session.end", "POST", "/api/sign-out", api.SignedIn, "Signs the caller out.", api.Do(d.signOutCall), NoSession),
		row("me.get", "GET", "/api/me", api.SignedIn, "Says who you are and what you may do.", api.Do(d.me)),
		row("me.alive", "POST", "/api/me/alive", api.SignedIn, "Says that somebody is there, so they stay signed in: a page sends it when somebody presses, types or opens it, at most once a minute. No other call says so.", api.Do(d.alive)),
		row("me.sessions", "GET", "/api/me/sessions", api.SignedIn, "Lists where you are signed in.", api.Do(d.sessionsOwn)),
		row("me.session_end", "DELETE", "/api/me/sessions/{id}", api.SignedIn, "Ends one of your sessions.", api.Do(d.sessionEnd), NoSuchSession),
		row("me.sessions_end", "DELETE", "/api/me/sessions", api.SignedIn, "Ends every session of yours but this one.", api.Do(d.sessionsEnd), NoSession),
		row("me.password", "PUT", "/api/me/password", rights.OwnSignIn, "Changes your own password and signs you out everywhere else.", api.Do(d.passwordSave), Busy),
		row("me.authenticator", "POST", "/api/me/authenticator", rights.OwnSignIn, "Begins to add or replace your own authenticator app: answers its secret.", api.Do(d.authenticatorBegin)),
		row("me.authenticator_save", "PUT", "/api/me/authenticator", rights.OwnSignIn, "Takes the new authenticator app once it shows a right code, and answers a new recovery code.", api.Do(d.authenticatorSave), WrongSecond, EnrolmentOver),
		row("me.authenticator_remove", "DELETE", "/api/me/authenticator", rights.OwnSignIn, "Removes your own authenticator app.", api.Do(d.authenticatorRemove), LastSecondFactor, LastWayIn),
		row("me.recovery_code", "POST", "/api/me/recovery-code", rights.OwnSignIn, "Makes a new recovery code to keep; the one before stops working.", api.Do(d.recoveryCode)),
		row("me.passkeys", "GET", "/api/me/passkeys", api.SignedIn, "Lists your own passkeys.", api.Do(d.passkeysOwn)),
		row("me.passkey_begin", "POST", "/api/me/passkeys/begin", rights.OwnSignIn, "Begins to make a passkey of your own: answers what the browser needs.", api.Do(d.passkeyAdd), NoPasskeys),
		row("me.passkey_save", "POST", "/api/me/passkeys", rights.OwnSignIn, "Stores the passkey the browser made.", api.Do(d.passkeySave), WrongPasskey, NoPasskeys, EnrolmentOver),
		row("me.passkey_remove", "DELETE", "/api/me/passkeys/{id}", rights.OwnSignIn, "Removes a passkey of your own.", api.Do(d.passkeyRemove), NoPasskey, LastSecondFactor, LastWayIn),
		row("me.keys", "GET", "/api/me/keys", api.SignedIn, "Lists your own keys; for a key, itself and the keys that came from it.", api.Do(d.keysOwn)),
		row("me.withdraw", "DELETE", "/api/me/keys/{id}", api.SignedIn, "Withdraws a key of your own and every key that came from it.", api.Do(d.keysWithdrawOwn), NoKey),
		row("permissions.list", "GET", "/api/permissions", api.SignedIn, "Lists every permission and whether you may give it.", api.Do(d.permissions)),
		row("people.list", "GET", "/api/people", rights.PeopleRead, "Lists the people with an account.", api.Do(d.peopleList)),
		row("people.get", "GET", "/api/people/{id}", rights.PeopleRead, "Reads one person.", api.Do(d.peopleGet), NoPerson),
		row("people.first", "POST", "/api/people/first", rights.PeopleAdmins, "Makes the first account, an admin. Only a command on the server can, and only while there is none.", api.Do(d.peopleFirst), with(AlreadySetUp, NameTaken)...),
		row("people.add", "POST", "/api/people", rights.PeopleManage, "Adds a person and answers the one-time code they sign in with.", api.Do(d.peopleAdd), with(NameTaken)...),
		row("people.save", "PUT", "/api/people/{id}", rights.PeopleManage, "Changes what a person may do, their shown name, and whether they get in.", api.Do(d.peopleSave), with(LastAdmin, NoPerson, AdminNeedsOwn)...),
		row("people.remove", "POST", "/api/people/{id}/remove", rights.PeopleManage, "Removes a person with their sessions. If they have keys, say for each what becomes of it.", api.Do(d.peopleRemove), with(LastAdmin, NoPerson, HasKeys, PersonOnly)...),
		row("people.sign_out", "POST", "/api/people/{id}/sign-out", rights.PeopleManage, "Ends every session of a person, such as one on a lost phone. Their password and keys stay.", api.Do(d.peopleSignOut), with(NoPerson)...),
		row("people.code", "POST", "/api/people/{id}/code", rights.PeopleRecover, "Makes a one-time code for somebody who lost their password, or their second factor too.", api.Do(d.peopleCode), with(NoPerson)...),
		row("people.unpause", "POST", "/api/people/{id}/unpause", rights.PeopleRecover, "Ends the pause after wrong passwords for somebody.", api.Do(d.peopleWake), with(NoPerson)...),
		row("people.wake", "POST", "/api/people/{id}/wake", rights.PeopleManage, "Wakes a person who sleeps since the accounts were restored. Their old password works again.", api.Do(d.peopleRouse), with(NoPerson)...),
		row("keys.wake", "POST", "/api/keys/{id}/wake", rights.KeysManage, "Wakes a key that sleeps since the accounts were restored.", api.Do(d.keysRouse), with(NoKey)...),
		row("people.wake_all", "POST", "/api/people/wake", rights.PeopleAdmins, "Wakes everybody and every key after a restore, also keys that were withdrawn since the copy was made. Only an admin may.", api.Do(d.rouseAll), with()...),
		row("keys.list", "GET", "/api/keys", rights.KeysManage, "Lists everybody's keys.", api.Do(d.keysList)),
		row("keys.make", "POST", "/api/keys", rights.KeysMake, "Makes a key of your own and answers its secret, once.", api.Do(d.keysMake), with(NoPerson, NameTaken)...),
		row("keys.save", "PUT", "/api/keys/{id}", rights.KeysMake, "Changes a key: its name, what it may do, its end, on or off. Of somebody else's key, with keys.manage, only to less. What is taken from it is taken from every key that came from it.", api.Do(d.keysSave), with(NoKey, NotYourKey, NameTaken)...),
		row("keys.new_secret", "POST", "/api/keys/{id}/secret", rights.KeysMake, "Gives a key of your own another secret and answers it, once. Number, name and permissions stay.", api.Do(d.keysRenew), with(NoKey, NotYourKey)...),
		row("keys.take_over", "POST", "/api/keys/{id}/take-over", rights.KeysMake, "Makes a key your own, with keys.manage also somebody else's, with every key that came from it. It no longer ends with the key it came from.", api.Do(d.keysTakeOver), with(NoKey, PersonOnly, NoPerson)...),
		row("keys.withdraw", "DELETE", "/api/keys/{id}", rights.KeysManage, "Withdraws anybody's key and every key that came from it.", api.Do(d.keysWithdraw), with(NoKey)...),
		row("sign_in_settings.get", "GET", "/api/settings/sign-in", rights.SignInSettings, "Reads the settings of the sign-in.", api.Do(d.rulesRead)),
		row("sign_in_settings.save", "PUT", "/api/settings/sign-in", rights.SignInSettings, "Saves the settings of the sign-in whole. Only an admin may change the login service. A secret left out stays.", api.Do(d.rulesSave), MoreThanYouHold),
		row("sign_in_settings.test", "POST", "/api/settings/sign-in/test", rights.SignInSettings, "Asks the login service, as it is typed in, how it works. Saves nothing. Whether it takes the client and its secret shows only when somebody signs in with it.", api.Do(d.rulesTry), MoreThanYouHold, ServiceDown),
		row("log.list", "GET", "/api/log", rights.LogRead, "Reads the security log, newest first.", api.Do(d.logList)),
	}
	for i := range calls {
		switch calls[i].Name {
		case "keys.save", "keys.take_over":
			calls[i].MayNeed = []string{rights.KeysManage}
		case "people.remove":
			calls[i].MayNeed = []string{rights.KeysMake, rights.KeysManage}
		}
	}
	if d.people != nil {
		for i := range calls {
			switch calls[i].Name {
			case "people.list", "people.get":
				calls[i].Shows = []string{"people"}
			case "keys.list":
				calls[i].Shows = []string{"keys"}
			}
		}
	}
	return calls
}

func (d *Door) me(ctx context.Context, _ none) (out Me, err error) {
	err = d.read(ctx, api.SignedIn, func(_ *bolttable.ReadTx, s *standing) error {
		out = Me{Person: s.id, Key: s.key, Name: s.person.Name, Shown: s.person.Shown, Holds: d.holds(s.Actor)}
		out.Service = s.person.Service != (identity{})
		out.SecondFactor = s.person.Authenticator != ""
		out.Admin = s.server || s.key == 0 && s.person.Grant.Admin
		if s.server {
			out.Name, out.Shown = serverName, serverShown
		}
		if s.session != 0 {
			out.SignInEnds = &s.ends
			if d.now().Before(s.sure) {
				out.FreshUntil = &s.sure
			}
		}
		return nil
	})
	return out, err
}

func (d *Door) permissions(ctx context.Context, _ none) (out PermissionList, err error) {
	err = d.read(ctx, api.SignedIn, func(_ *bolttable.ReadTx, s *standing) error {
		for _, p := range d.list.All() {
			g := d.personGrant(false, []string{p.Name}).rights()
			out.Items = append(out.Items, Permission{
				Name: p.Name, About: p.About, Grave: p.Grave, Fresh: p.Fresh, PeopleOnly: p.PeopleOnly,
				GivePeople: s.MayGivePerson(g) == nil, GiveKeys: s.MayGiveKey(g) == nil,
			})
		}
		return nil
	})
	return out, err
}

func (d *Door) logList(ctx context.Context, in logPage) (out api.List[LogLine], err error) {
	rg := bolttable.Range{Reverse: true}
	if in.Position != "" {
		before, bad := strconv.ParseUint(in.Position, 10, 63)
		if bad != nil {
			return out, api.Refuse(api.InvalidNext, "")
		}
		rg.To = bolttable.Uint64Key{}.AppendKey(nil, before)
	}
	err = d.read(ctx, rights.LogRead, func(tx *bolttable.ReadTx, _ *standing) error {
		return entries.Scan(tx, rg, func(id uint64, e *entry) (bool, error) {
			if len(out.Items) == in.Limit {
				next := strconv.FormatInt(out.Items[in.Limit-1].ID, 10)
				out.Next = &next
				return false, nil
			}
			out.Items = append(out.Items, LogLine{ID: int64(id), When: e.When, What: e.What, By: Maker(e.By), From: e.From, Person: e.Person, Key: e.Key, Name: e.Name, ByName: e.ByName, ByKey: e.ByKey, Gained: e.Gained, Lost: e.Lost, WasPerson: e.WasPerson, WasName: e.WasName}) //nolint:gosec // counts from 1
			return true, nil
		})
	})
	return out, err
}
