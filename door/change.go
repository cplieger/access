package door

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/cplieger/access/onetime"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// The refusals of this package, beside api's own.
var (
	NotSetUp         = api.Code{Name: "not_set_up", Status: 401, About: "Nobody has an account yet. The first one is made by a command on the server: people.first."}
	TwoCredentials   = api.Code{Name: "two_credentials", Status: 400, About: "Send a key or a session cookie, one of them."}
	TooStrongForHTTP = api.Code{Name: "key_too_strong_for_http", Status: 403, About: "This key holds a grave permission and was sent unencrypted, so others may have read it. Tell the person it belongs to: they make a new one and withdraw this. Use the https address."}
	WrongSecond      = api.Code{Name: "wrong_second_factor", Status: 403, About: "The code of the authenticator app is wrong or was used already. Wait for the next one, or use the saved recovery code."}
	EnrolmentOver    = api.Code{Name: "enrolment_over", Status: 409, About: "Adding the authenticator app took too long. Begin again."}
	WrongPasskey     = api.Code{Name: "wrong_passkey", Status: 403, About: "This passkey is not known here, or its answer came too late or twice. Begin again."}
	NoPasskeys       = api.Code{Name: "passkeys_unavailable", Status: 409, About: "Passkeys work only under the app's own https name."}
	NoPasskey        = api.Code{Name: "no_such_passkey", Status: 404, About: "You have no passkey with this number."}
	LastSecondFactor = api.Code{Name: "last_second_factor", Status: 409, About: "It is the only second factor. Add another one first."}
	WrongSignIn      = api.Code{Name: "wrong_sign_in", Status: 403, About: "The name or the password is wrong, or the one-time code has ended. After ten wrong tries the account pauses, for the right password too: a minute at first, then up to twelve hours each time, and after a hundred for good. A one-time code always works."}
	Busy             = api.Code{Name: "busy", Status: 503, About: "Too many sign-ins at this moment. Try again."}
	MoreThanYouHold  = api.Code{Name: "more_than_you_hold", Status: 403, About: "You cannot give what you do not hold, nor change somebody who holds more than you. detail names what is missing; admin stands for being one.", Values: map[string]string{detailPermission: "string"}}
	LastAdmin        = api.Code{Name: "last_admin", Status: 409, About: "After this no admin could sign in any more. Make another one first."}
	NameTaken        = api.Code{Name: "name_taken", Status: 409, About: "Somebody or something has this name already."}
	NoSuchSession    = api.Code{Name: "no_such_session", Status: 404, About: "You have no session with this number."}
	UseService       = api.Code{Name: "use_login_service", Status: 403, About: "Only admins sign in here themselves. Sign in with the login service."}
	NoService        = api.Code{Name: "no_login_service", Status: 409, About: "This app uses no login service."}
	ServiceDown      = api.Code{Name: "login_service_down", Status: 503, About: "The login service does not answer, or not as it should. The app's log says more. An admin can sign in without it."}
	ServiceFailed    = api.Code{Name: "login_service_failed", Status: 403, About: "The sign-in with the login service did not come to an end. Begin again."}
	NotKnown         = api.Code{Name: "not_known_here", Status: 403, About: "The login service knows you, this app does not. Ask for an account."}
	IdentityTaken    = api.Code{Name: "identity_taken", Status: 409, About: "Somebody here signs in with this account of the login service already."}
	AdminNeedsOwn    = api.Code{Name: "admin_needs_own_sign_in", Status: 409, About: "An admin must get in while the login service is down, so they need a password of their own first."}
	NotLinked        = api.Code{Name: "not_linked", Status: 409, About: "Your account is not connected with the login service."}
	LastWayIn        = api.Code{Name: "last_way_in", Status: 409, About: "It is the only way you sign in. Add a password or a passkey first."}
	NoPerson         = api.Code{Name: "no_such_person", Status: 404, About: "No person has this number."}
	NotYourKey       = api.Code{Name: "not_your_key", Status: 403, About: "Only the person a key belongs to, or a command on the server, gives it more, a later end or a new secret: the secret acts in their name. Take the key over first."}
	PersonOnly       = api.Code{Name: "person_only", Status: 403, About: "Only a person can take a key over, not another key."}
	HasKeys          = api.Code{Name: "has_keys", Status: 409, About: "This person has keys, named in detail.keys, with their numbers in detail.ids in the same order. Say for each number in keys what becomes of it: ends, goes_on, or goes_on_with_new_secret. Keys that came from one of them follow it.", Values: map[string]string{detailKeys: "strings", detailIDs: "strings"}}
	NoKey            = api.Code{Name: "no_such_key", Status: 404, About: "No key has this number, or it is not yours."}
	AlreadySetUp     = api.Code{Name: "already_set_up", Status: 409, About: "There are accounts already. people.add makes further ones, people.code lets somebody in who cannot sign in."}
)

// detailPermission is where a refusal names a permission in its detail.
const detailPermission = "permission"

const detailKeys, detailIDs = "keys", "ids" // the names and numbers of keys to decide on

// adminWord stands for being an admin where permissions are named, and is the
// name of the admin who is made with an app's first key.
const adminWord = "admin"

// change is one save made for a caller. Every rule is decided inside it, on
// what is stored at that moment.
type change struct {
	*standing
	tx    *bolttable.Tx
	now   time.Time
	rules *rules
	noted []entry // written to the log in this save
	over  []int64 // sessions, keys and people whose connections end after the save
	aged  []int64 // the same, of what ran out of time: nobody ended it
	out   []signedOut
	// What the app hears of this save, and its number; 0 for nothing.
	news   news
	newsID int64
}

// save is the one way a call changes something: it reads the caller anew,
// asks again for need, runs fn, and refuses the whole when it would leave no
// admin.
func (d *Door) save(ctx context.Context, need string, fn func(*change) error) error {
	who, err := callerOf(ctx)
	if err != nil {
		return err
	}
	return d.change(ctx, func(c *change) error {
		s, err := d.stand(c.tx.Read(), who, c.now)
		if err != nil {
			return err
		}
		if err := d.may(s, need, c.now); err != nil {
			return err
		}
		c.standing = s
		return fn(c)
	})
}

func (d *Door) change(ctx context.Context, fn func(*change) error) error {
	var c *change
	err := d.db.Update(ctx, func(tx *bolttable.Tx) error {
		c = &change{tx: tx, now: d.now(), rules: d.rules.Load()}
		before, err := countAdmins(tx.Read())
		if err != nil {
			return err
		}
		err = fn(c)
		if err != nil {
			return err
		}
		after, err := countAdmins(tx.Read())
		if err != nil {
			return err
		}
		if before.any > 0 && after.any == 0 || before.joined > 0 && after.joined == 0 {
			return api.Refuse(LastAdmin, "")
		}
		return c.write(d)
	})
	if err == nil || errors.Is(err, bolttable.ErrCommitUnknown) { // unknown: it may stand
		d.tell(c)
	}
	return err
}

// tell ends the connections a saved change ends, and says what changed to
// open pages and to the app.
func (d *Door) tell(c *change) {
	d.live.end(append(c.aged, c.over...))
	for _, e := range c.noted {
		switch {
		case d.people == nil:
		case e.Key != 0:
			d.keys.Changed()
		case e.What == "person.removed" || e.What == "everybody.woken": // with their keys
			d.keys.Changed()
			d.people.Changed()
		case e.Person != 0:
			d.people.Changed(strconv.FormatInt(e.Person, 10))
		}
	}
	if c.newsID != 0 {
		if err := d.say(c.newsID, &c.news); err != nil {
			d.log.Warn("the app could not take the news of a sign-out; it is told again every minute", "error", err)
		}
	}
}

type admins struct{ any, joined int }

// countAdmins counts the people who are switched on and admin; joined ones
// have a password of their own.
func countAdmins(tx *bolttable.ReadTx) (n admins, err error) {
	err = people.Scan(tx, bolttable.Range{}, func(_ int64, p *person) (bool, error) {
		if p.Grant.Admin && !p.Off && !p.Asleep {
			n.any++
			if p.Password != "" {
				n.joined++
			}
		}
		return true, nil
	})
	return n, err
}

// note writes a line of the security log, in the same save.
func (c *change) note(what string, e entry) error {
	e.When, e.What = c.now, what
	switch {
	case c.standing != nil && c.server:
		e.By, e.ByName = maker{}, serverName
	case c.standing != nil:
		e.By, e.ByName, e.ByKey = c.by(), c.person.Name, c.keyRow.Name
	case e.By.Person != 0 && e.By.Person == e.Person: // a sign-in
		e.ByName = e.Name
	}
	id, err := entries.NextID(c.tx)
	if err != nil {
		return err
	}
	if id > logKeeps {
		if _, err := entries.Delete(c.tx, id-logKeeps); err != nil {
			return err
		}
	}
	c.noted = append(c.noted, e)
	return entries.Insert(c.tx, id, &e)
}

// ends ends the connections of a session or key after the save.
func (c *change) ends(id int64, aged bool) {
	if aged {
		c.aged = append(c.aged, id)
	} else {
		c.over = append(c.over, id)
	}
}

func (c *change) somebody(id int64) (person, error) {
	p, found, err := people.Get(c.tx.Read(), id)
	if err == nil && !found {
		err = api.Refuse(NoPerson, "")
	}
	return p, err
}

// signOut ends every session of a person, except one.
func (c *change) signOut(id, except int64) error {
	c.out = append(c.out, signedOut{id, except})
	open, err := under(c.tx.Read(), sessionsByPerson, number(id))
	if err != nil {
		return err
	}
	for _, s := range open {
		if s == except {
			continue
		}
		e, _, err := sessions.Get(c.tx.Read(), s)
		if err != nil {
			return err
		}
		if _, err := sessions.Delete(c.tx, s); err != nil {
			return err
		}
		c.ends(s, c.rules.over(&e, e.from(), c.now))
	}
	return nil
}

// shutOut ends whatever is open for a person and forgets their browsers.
func (c *change) shutOut(id int64, p *person) error {
	if err := c.forgetBrowsers(id, p); err != nil {
		return err
	}
	return errors.Join(c.signOut(id, 0), c.dropCodes(id))
}

// dropCodes makes every code for a person worthless.
func (c *change) dropCodes(id int64) error {
	old, err := under(c.tx.Read(), codesByPerson, number(id))
	if err != nil {
		return err
	}
	return removeAll(c.tx, codes, old)
}

// newCode makes the one valid code for a person.
func (c *change) newCode(id int64, doing string, whole bool) (CodeMade, error) {
	if err := c.dropCodes(id); err != nil {
		return CodeMade{}, err
	}
	shown, digest := onetime.New()
	row := code{Person: id, Whole: whole, Doing: doing, MadeBy: c.by(), Ends: c.now.Add(codeLasts)}
	return CodeMade{Person: id, Code: shown.Reveal(), Ends: row.Ends}, codes.Insert(c.tx, digest[:], &row)
}

// makerStands reports whether whoever made a code could make it now, for a
// person who holds g.
func (d *Door) makerStands(tx *bolttable.ReadTx, m maker, doing string, g grant, now time.Time) (bool, error) {
	var a rights.Actor
	if m == (maker{}) {
		a = d.list.Server()
	} else {
		p, found, err := people.Get(tx, m.Person)
		if err != nil || !found || p.Off || p.Asleep {
			return false, err
		}
		a = d.list.Person(p.Grant.rights())
		if m.Key != 0 {
			k, found, err := keys.Get(tx, m.Key)
			if err != nil || !found || k.Person != m.Person { // taken over since
				return false, err
			}
			if on, err := k.on(tx, now); err != nil || !on {
				return false, err
			}
			a = d.list.Key(k.Grant.rights(), p.Grant.rights())
		}
	}
	return a.MayTouch(doing, g.rights()) == nil, nil
}

// refused turns a rule of package rights into the answer; path is the field
// that named the permission, and asked what stood in it.
func refused(err error, path string, asked ...string) error {
	var r *rights.RefusalError
	if !errors.As(err, &r) {
		return err
	}
	if i := slices.Index(asked, r.Permission); i >= 0 {
		path = fmt.Sprintf("%s[%d]", path, i)
	}
	switch {
	case errors.Is(err, rights.ErrUnknown):
		return field(path, "unknown_permission")
	case errors.Is(err, rights.ErrNotForKeys):
		return field(path, "not_for_keys")
	case errors.Is(err, rights.ErrGrave):
		return field(path, "is_grave")
	case errors.Is(err, rights.ErrNotGrave):
		return field(path, "is_not_grave")
	}
	e := api.Refuse(MoreThanYouHold, "")
	e.Detail = map[string]any{detailPermission: r.Permission}
	if r.Permission == "" {
		e.Detail[detailPermission] = adminWord
	}
	return e
}

func field(path, code string) error {
	e := api.Refuse(api.InvalidRequest, "")
	e.Fields = []api.Field{{Path: path, Code: code}}
	return e
}
