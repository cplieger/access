package door

import (
	"context"
	"errors"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/onetime"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// SignIn is one step of the sign-in conversation. Every step sends
// everything known so far, so the last one is decided on all of it.
type SignIn struct {
	// Left out when a passkey says it all.
	Name string `json:"name,omitempty" max:"256"`
	// The password, or a one-time code in its place.
	Password string `json:"password,omitempty" max:"1024"`
	// Asked for after a one-time code.
	NewPassword string `json:"new_password,omitempty" max:"1024"`
	// The code the authenticator app shows, or the saved recovery code in
	// its place; then a new app is asked for.
	SecondFactor string `json:"second_factor,omitempty" max:"64"`
	// A passkey, begun by session.passkey: alone, or as the second factor.
	Passkey *PasskeyAnswer `json:"passkey,omitempty"`
	// A new authenticator app or a new passkey.
	NewSecondFactor *Enrolled `json:"new_second_factor,omitempty"`
}

// SignInNeed is something the sign-in still asks for.
type SignInNeed string

// What a sign-in can ask for: the fields of SignIn.
const (
	NeedNewPassword     SignInNeed = "new_password"
	NeedSecondFactor    SignInNeed = "second_factor"
	NeedPasskey         SignInNeed = "passkey"
	NeedNewSecondFactor SignInNeed = "new_second_factor"
)

// Values lists what can be asked for.
func (SignInNeed) Values() []string {
	return []string{string(NeedNewPassword), string(NeedSecondFactor), string(NeedPasskey), string(NeedNewSecondFactor)}
}

// SignInAnswer is how far a sign-in came.
type SignInAnswer struct {
	In     bool         `json:"in"`
	Needed []SignInNeed `json:"needed"` // Send these too, with the rest again.
	// What to put into the authenticator app, when a new one is needed.
	Enrolment *Enrolment `json:"enrolment,omitempty"`
	// With a new authenticator app: the code to keep on paper. It is shown
	// this once.
	RecoveryCode string `json:"recovery_code,omitempty"`
}

// PasswordNew is a new password.
type PasswordNew struct {
	Password string `json:"password" min:"1" max:"1024"`
}

type (
	signIn      struct{ Body SignIn }
	passwordNew struct{ Body PasswordNew }
)

func (d *Door) signIn(ctx context.Context, in signIn) (SignInAnswer, error) {
	if api.Unencrypted(api.Request(ctx)) {
		return SignInAnswer{}, api.Refuse(TooStrongForHTTP, "People sign in over HTTPS only.")
	}
	if b := in.Body; b.Name == "" || b.Password == "" {
		if b.Passkey != nil && b.Name == "" && b.Password == "" {
			return d.signInByPasskey(ctx, b)
		}
		path := "password"
		if b.Name == "" {
			path = "name"
		}
		return SignInAnswer{}, field(path, "required")
	}
	name, err := access.NormalizeUsername(in.Body.Name)
	if err != nil {
		name = "" // nobody's: it goes the same way as a wrong one
	}
	if digest, ok := onetime.Recognise(in.Body.Password); ok {
		valid := false
		err := d.db.View(ctx, func(tx *bolttable.ReadTx) (err error) {
			_, _, _, valid, err = d.codeFor(tx, digest, name, d.now())
			return err
		})
		if err != nil {
			return SignInAnswer{}, err
		}
		if valid {
			return d.signInByCode(ctx, name, digest, in.Body)
		}
	}
	return d.signInByPassword(ctx, name, in.Body)
}

func (d *Door) signInByPasskey(ctx context.Context, in SignIn) (SignInAnswer, error) {
	if in.NewPassword != "" || in.SecondFactor != "" || in.NewSecondFactor != nil {
		return SignInAnswer{}, field("passkey", "stands_alone")
	}
	return d.arrive(ctx, "signed_in.passkey", in, func(c *change) (*proof, error) {
		id, p, err := d.prove(ctx, c, *in.Passkey)
		if err == nil && p.Asleep {
			err = api.Refuse(WrongPasskey, "")
		}
		return &proof{id: id, person: p, whole: true}, err
	})
}

// codeFor is the person a code lets in now, under the name they typed.
func (d *Door) codeFor(tx *bolttable.ReadTx, digest onetime.Digest, name string, now time.Time) (c code, id int64, p person, ok bool, err error) {
	c, found, err := codes.Get(tx, digest[:])
	if err != nil || !found || !now.Before(c.Ends) {
		return c, 0, p, false, err
	}
	p, found, err = people.Get(tx, c.Person)
	if err != nil || !found || p.Off || p.Name != name {
		return c, 0, p, false, err
	}
	ok, err = d.makerStands(tx, c.MadeBy, c.Doing, p.Grant, now)
	return c, c.Person, p, ok, err
}

func (d *Door) signInByCode(ctx context.Context, name string, digest onetime.Digest, in SignIn) (SignInAnswer, error) {
	if in.SecondFactor != "" {
		if err := d.tryCode(ctx, digest); err != nil {
			return SignInAnswer{}, err
		}
	}
	var hash access.Hash
	if in.NewPassword != "" {
		var err error
		if hash, err = d.hashNew(ctx, in.NewPassword, name, "new_password"); err != nil {
			return SignInAnswer{}, err
		}
	}
	a, err := d.arrive(ctx, "signed_in.code", in, func(c *change) (*proof, error) {
		row, id, p, ok, err := d.codeFor(c.tx.Read(), digest, name, c.now)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, api.Refuse(WrongSignIn, "")
		}
		p.Asleep = false // the code wakes them
		pr := &proof{id: id, person: p, changed: true}
		if row.Whole {
			pr.Authenticator, pr.Saved = "", nil
			if err := c.dropPasskeys(id); err != nil {
				return nil, err
			}
		}
		if hash.IsZero() {
			pr.needed = append(pr.needed, NeedNewPassword)
		}
		pr.Password = hash.Reveal()
		return pr, nil
	})
	if err == nil && !a.In && in.SecondFactor != "" {
		err = d.takeBackCode(ctx, digest)
	}
	return a, err
}

func (d *Door) signInByPassword(ctx context.Context, name string, in SignIn) (SignInAnswer, error) {
	permit, err := d.hasher.ReserveAnonymous(ctx)
	if errors.Is(err, access.ErrHashBusy) {
		return SignInAnswer{}, busy()
	}
	if err != nil {
		return SignInAnswer{}, err
	}
	defer permit.Release()
	stored, this, err := d.try(ctx, name)
	if err != nil {
		return SignInAnswer{}, err
	}
	hash := d.nobody
	if stored != "" {
		hash = access.NewHash(stored)
	}
	right, _, err := permit.Verify(in.Password, hash)
	if err != nil {
		return SignInAnswer{}, err
	}
	if !right || stored == "" {
		return SignInAnswer{}, api.Refuse(WrongSignIn, "")
	}
	a, err := d.arrive(ctx, "signed_in.password", in, func(c *change) (*proof, error) {
		id, p, found, err := find(c.tx.Read(), peopleByName, []byte(name))
		if err != nil {
			return nil, err
		}
		if !found || p.Off || p.Asleep || p.Password != stored {
			return nil, api.Refuse(WrongSignIn, "")
		}
		if in.NewPassword != "" {
			return nil, field("new_password", "not_wanted")
		}
		return &proof{id: id, person: p}, nil
	})
	if err == nil && !a.In {
		err = d.takeBack(ctx, this)
	}
	return a, err
}

// proof is a person as far as a sign-in has proved and changed them.
type proof struct {
	person
	id      int64
	needed  []SignInNeed
	changed bool // their sign-in changed, so what was open ends
	whole   bool // no second factor is needed beside what they showed
	service bool // the login service says who they are
	// again and proved are for a service: a sign-in here always proves both.
	again        bool
	proved       time.Time
	dropPasskeys bool
	SignInAnswer
}

// errStill ends the save of a sign-in that needs more: nothing is kept.
var errStill = errors.New("door: the sign-in needs more")

// arrive is the closing step of every sign-in: in one save it lets prove
// decide on what is stored now, asks for the second factor, ends the session
// this browser had, and begins the new one. When something is still needed it
// keeps nothing.
func (d *Door) arrive(ctx context.Context, how string, in SignIn, prove func(*change) (*proof, error)) (SignInAnswer, error) {
	token, hash := access.GenerateSessionToken()
	var pr *proof
	err := d.change(ctx, func(c *change) (err error) {
		if pr, err = prove(c); err != nil {
			return err
		}
		if !pr.whole {
			if err := d.second(ctx, c, pr, in); err != nil {
				return err
			}
		}
		if len(pr.needed) > 0 {
			return errStill
		}
		if s := d.service.Load(); s != nil && s.Only && !pr.service && !pr.Grant.Admin {
			return api.Refuse(UseService, "")
		}
		if !pr.service {
			pr.again, pr.proved = true, c.now
		}
		if pr.dropPasskeys {
			if err := c.dropPasskeys(pr.id); err != nil {
				return err
			}
		}
		if err := c.arrived(d, api.Request(ctx), pr.id, &pr.person); err != nil {
			return err
		}
		if pr.changed {
			pr.Revision++
			if err := c.forgetBrowsers(pr.id, &pr.person); err != nil {
				return err
			}
			if err := c.signOut(pr.id, 0); err != nil { // a one-time code goes with it
				return err
			}
		}
		if err := people.Put(c.tx, pr.id, &pr.person); err != nil {
			return err
		}
		from, browser := whence(api.Request(ctx))
		number, row := newID(), session{Person: pr.id, Hash: hash.Reveal(), SignedIn: c.now, Proved: pr.proved, Seen: c.now, From: from, Browser: browser}
		if old := d.cookie.ReadCookie(api.Request(ctx)); old != "" {
			before, had, found, err := findRow(c.tx.Read(), sessionsByHash, access.SessionHash(old).Reveal())
			if err != nil {
				return err
			}
			switch {
			case found && had.Person == pr.id && !had.over(c.now):
				number, row.Again = before, pr.again // the same session under a new secret
			case found:
				if _, err := sessions.Delete(c.tx, before); err != nil {
					return err
				}
				c.ends(before, had.over(c.now))
			}
		}
		if err := sessions.Put(c.tx, number, &row); err != nil {
			return err
		}
		return c.note(how, entry{From: from, By: maker{Person: pr.id}, Person: pr.id, Name: pr.Name})
	})
	if errors.Is(err, errStill) {
		return SignInAnswer{Needed: pr.needed, Enrolment: pr.Enrolment}, nil
	}
	if err != nil {
		return SignInAnswer{}, err
	}
	// Only after the save: the way back from a login service is a good answer
	// also when the sign-in failed, and must not replace a session that works.
	return SignInAnswer{In: true, Needed: []SignInNeed{}, RecoveryCode: pr.RecoveryCode}, errors.Join(
		d.remember(ctx, pr.id, &pr.person, d.now()),
		api.SetCookie(ctx, d.cookie.Cookie(token.Reveal(), int(sessionWhole/time.Second))))
}

func busy() error {
	e := api.Refuse(Busy, "")
	e.RetryAfter = time.Second
	return e
}

// hashNew checks a new password and hashes it; path is the field it came in.
func (d *Door) hashNew(ctx context.Context, password, name, path string) (access.Hash, error) {
	err := errors.Join(access.ValidatePasswordLength(password), access.ValidatePasswordCommon(password),
		access.ValidatePasswordContext(password, access.PasswordContext{Username: name, ForbiddenWords: []string{d.cookie.Name}}))
	var bad *access.PasswordError
	if errors.As(err, &bad) {
		e := api.Refuse(api.InvalidRequest, "")
		f := api.Field{Path: path, Code: string(bad.Reason)}
		if bad.Min > 0 {
			low, high := int64(bad.Min), int64(bad.Max)
			f.Min, f.Max = &low, &high
		}
		e.Fields = []api.Field{f}
		return access.Hash{}, e
	}
	if err != nil {
		return access.Hash{}, err
	}
	hash, err := d.hasher.Hash(ctx, password)
	if errors.Is(err, access.ErrHashBusy) {
		return hash, busy()
	}
	return hash, err
}

func (d *Door) signOutCall(ctx context.Context, _ none) (api.None, error) {
	err := d.save(ctx, api.SignedIn, func(c *change) error {
		if c.session == 0 {
			return api.Refuse(NoSession, "")
		}
		if _, err := sessions.Delete(c.tx, c.session); err != nil {
			return err
		}
		c.over = append(c.over, c.session)
		return c.note("signed_out", entry{Person: c.id, Name: c.person.Name})
	})
	if err == nil {
		err = api.SetCookie(ctx, d.cookie.Cookie("", -1))
	}
	return api.None{}, err
}

func (d *Door) passwordSave(ctx context.Context, in passwordNew) (api.None, error) {
	var name string
	if err := d.read(ctx, rights.OwnSignIn, func(_ *bolttable.ReadTx, s *standing) error { name = s.person.Name; return nil }); err != nil {
		return api.None{}, err
	}
	hash, err := d.hashNew(ctx, in.Body.Password, name, "password")
	if err != nil {
		return api.None{}, err
	}
	return api.None{}, d.changeOwn(ctx, "password.changed", func(_ *change, p *person) error {
		p.Password = hash.Reveal()
		return nil
	})
}

// usedUp ends what a second sign-in allowed: the next change of one's own
// sign-in asks again.
func (c *change) usedUp() error {
	e, _, err := sessions.Get(c.tx.Read(), c.session)
	if err != nil {
		return err
	}
	e.Again = false
	return sessions.Put(c.tx, c.session, &e)
}
