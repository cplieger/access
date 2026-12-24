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
	// The answer to the last puzzle, beside a password. Each counts once.
	Puzzle string `json:"puzzle,omitempty" max:"64"`
}

// SignInNeed is something the sign-in still asks for.
type SignInNeed string

// What a sign-in can ask for: the fields of SignIn.
const (
	NeedNewPassword     SignInNeed = "new_password"
	NeedSecondFactor    SignInNeed = "second_factor"
	NeedPasskey         SignInNeed = "passkey"
	NeedNewSecondFactor SignInNeed = "new_second_factor"
	NeedPuzzle          SignInNeed = "puzzle"
)

// Values lists what can be asked for.
func (SignInNeed) Values() []string {
	return []string{string(NeedNewPassword), string(NeedSecondFactor), string(NeedPasskey), string(NeedNewSecondFactor), string(NeedPuzzle)}
}

// SignInAnswer is how far a sign-in came.
type SignInAnswer struct {
	In     bool         `json:"in"`
	Needed []SignInNeed `json:"needed"` // Send these too, with the rest again.
	// A puzzle for the next step, from a browser that is not known yet: some
	// work before a password is looked at, so that trying many costs much.
	Puzzle string `json:"puzzle,omitempty"`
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
	if b := in.Body; b.Name == "" || b.Password == "" {
		if b.Passkey != nil && b.Name == "" && b.Password == "" {
			return d.signInByPasskey(ctx, b)
		}
		path := "password"
		if b.Name == "" {
			path = "name"
		}
		return SignInAnswer{}, field(path, "missing")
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
	var hash access.Hash
	if in.NewPassword != "" {
		var err error
		if hash, err = d.hashNew(ctx, in.NewPassword, name, "new_password"); err != nil {
			return SignInAnswer{}, err
		}
	}
	if in.SecondFactor != "" {
		if err := d.tryCode(ctx, digest); err != nil {
			return SignInAnswer{}, err
		}
	}
	a, err := d.arrive(ctx, "signed_in.code", in, func(c *change) (*proof, error) {
		return d.useCode(c, digest, name, hash)
	})
	if in.SecondFactor != "" && nothingWrong(a, err) {
		err = errors.Join(err, d.takeBackCode(ctx, digest))
	}
	return a, err
}

// useCode lets the person of a code in with a new password, hash; without
// one it asks for it.
func (d *Door) useCode(c *change, digest onetime.Digest, name string, hash access.Hash) (*proof, error) {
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
		pr.Authenticator, pr.Saved, pr.Service = "", nil, identity{}
		if err := c.dropPasskeys(id); err != nil {
			return nil, err
		}
	}
	if hash.IsZero() {
		pr.needed = append(pr.needed, NeedNewPassword)
	}
	pr.Password = hash.Reveal()
	return pr, nil
}

func (d *Door) signInByPassword(ctx context.Context, name string, in SignIn) (SignInAnswer, error) {
	known, err := d.knownAs(ctx, name)
	if err != nil {
		return SignInAnswer{}, err
	}
	if !known && d.puzzles.Check(in.Puzzle) != nil { // before anything is looked up or hashed
		return d.askPuzzle()
	}
	a, err := d.passwordIn(ctx, name, in)
	if err == nil && !known && !a.In {
		a.Puzzle, _ = d.puzzles.Task() // in a second with too many it is asked for in the next step
	}
	return a, err
}

func (d *Door) askPuzzle() (SignInAnswer, error) {
	task, err := d.puzzles.Task()
	if err != nil {
		return SignInAnswer{}, busy()
	}
	return SignInAnswer{Needed: []SignInNeed{NeedPuzzle}, Puzzle: task}, nil
}

func (d *Door) passwordIn(ctx context.Context, name string, in SignIn) (SignInAnswer, error) {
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
	a, err := d.arrive(ctx, "signed_in.password", in, func(c *change) (_ *proof, err error) {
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
	if nothingWrong(a, err) {
		err = errors.Join(err, d.takeBack(ctx, this))
	}
	return a, err
}

// nothingWrong reports whether a sign-in did not come to its end although
// everything typed was right: more is needed, or it has to go another way.
func nothingWrong(a SignInAnswer, err error) bool {
	var e *api.Error
	return err == nil && !a.In || errors.As(err, &e) && e.Code.Name == UseService.Name
}

// proof is a person as far as a sign-in has proved and changed them.
type proof struct {
	person
	id      int64
	needed  []SignInNeed
	changed bool      // their sign-in changed, so what was open ends
	whole   bool      // no second factor is needed beside what they showed
	service bool      // the login service says who they are
	sure    time.Time // when they proved it to the service once more; a sign-in here proves it now
	SignInAnswer
}

// errStill ends the save of a sign-in that needs more: nothing is kept.
var errStill = errors.New("door: the sign-in needs more")

// arrive is the closing step of every sign-in: in one save it lets prove
// decide on what is stored now, asks for the second factor, ends the session
// this browser had, and begins the new one. When something is still needed it
// keeps nothing.
func (d *Door) arrive(ctx context.Context, how string, in SignIn, prove func(*change) (*proof, error)) (SignInAnswer, error) {
	d.saving.RLock()
	defer d.saving.RUnlock()
	token, hash := access.GenerateSessionToken()
	var pr *proof
	err := d.change(ctx, func(c *change) (err error) {
		if pr, err = prove(c); err != nil {
			return err
		}
		return d.letIn(ctx, c, pr, in, how, hash.Reveal())
	})
	if errors.Is(err, errStill) {
		a := SignInAnswer{Needed: pr.needed, Enrolment: pr.Enrolment}
		if a.Enrolment == nil {
			return a, nil
		}
		return a, d.keepEnrolment(ctx, a.Enrolment)
	}
	if err != nil {
		return SignInAnswer{}, err
	}
	// Only after the save: the way back from a login service is a good answer
	// also when the sign-in failed, and must not replace a session that works.
	return SignInAnswer{In: true, Needed: []SignInNeed{}, RecoveryCode: pr.RecoveryCode}, errors.Join(
		d.remember(ctx, pr.id, &pr.person, d.now()),
		api.SetCookie(ctx, d.cookie.Cookie(token.Reveal(), int(d.rules.Load().longest()/time.Second))),
	)
}

// letIn is the save of arrive, for whom pr says.
func (d *Door) letIn(ctx context.Context, c *change, pr *proof, in SignIn, how, hash string) error {
	had, err := d.hadBefore(ctx, c, pr.id)
	if err != nil {
		return err
	}
	// Whoever is in may prove it once more, so that they can connect
	// their account with the service.
	if d.rules.Load().onlyService() && !pr.service && !pr.Grant.Admin && !had.live {
		return api.Refuse(UseService, "")
	}
	if !pr.whole {
		if err := d.second(ctx, c, pr, in); err != nil {
			return err
		}
	}
	if len(pr.needed) > 0 {
		return errStill
	}
	if !pr.service {
		pr.sure = c.now
	}
	if err := c.arrived(d, api.Request(ctx), pr.id, &pr.person); err != nil {
		return err
	}
	if pr.changed {
		pr.Revision++
		if err := c.shutOut(pr.id, &pr.person); err != nil {
			return err
		}
	}
	if err := people.Put(c.tx, pr.id, &pr.person); err != nil {
		return err
	}
	from, browser := whence(api.Request(ctx))
	if err := c.beginSession(had, &session{Person: pr.id, Hash: hash, SignedIn: c.now, Seen: c.now, From: from, Browser: browser}, pr.sure); err != nil {
		return err
	}
	return c.note(how, entry{From: from, By: maker{Person: pr.id}, Person: pr.id, Name: pr.Name})
}

// earlier is the session a browser had when somebody signed in with it.
type earlier struct {
	numbered
	live bool // it is the same person's and has not ended
}

func (d *Door) hadBefore(ctx context.Context, c *change, person int64) (had earlier, err error) {
	old := d.cookie.ReadCookie(api.Request(ctx))
	if old == "" {
		return had, nil
	}
	found := false
	had.number, had.session, found, err = find(c.tx.Read(), sessionsByHash, []byte(access.SessionHash(old).Reveal()))
	at, _ := api.ClientAddr(api.Request(ctx))
	had.live = found && had.Person == person && !c.rules.over(&had.session, at, c.now)
	return had, err
}

// beginSession stores a new session in the place of the one the browser had.
// A session that goes on notes sure, the time of the proof, so that sensitive
// changes do not ask for a while; a new one never does.
func (c *change) beginSession(had earlier, row *session, sure time.Time) error {
	// Its row may be gone by now: a changed sign-in ends every session.
	_, there, err := sessions.Get(c.tx.Read(), had.number)
	if err != nil {
		return err
	}
	number := newID()
	switch {
	case there && had.live:
		number, row.Sure = had.number, latest(sure, had.Sure) // the same session under a new secret
	case there:
		if _, err = sessions.Delete(c.tx, had.number); err != nil {
			return err
		}
		c.ends(had.number, c.rules.over(&had.session, had.from(), c.now))
	}
	return sessions.Put(c.tx, number, row)
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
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
	if bad, ok := errors.AsType[*access.PasswordError](err); ok {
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
