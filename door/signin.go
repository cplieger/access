package door

import (
	"context"
	"errors"
	"net/http"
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
	Name string `json:"name" min:"1" max:"256"`
	// The password, or a one-time code in its place.
	Password string `json:"password" min:"1" max:"1024"`
	// Asked for after a one-time code.
	NewPassword string `json:"new_password,omitempty" max:"1024"`
}

// Need is something the sign-in still asks for.
type Need string

// NeedNewPassword asks for a password to replace the one-time code.
const NeedNewPassword Need = "new_password"

// Values lists what can be asked for.
func (Need) Values() []string { return []string{string(NeedNewPassword)} }

// Arrival is how far a sign-in came.
type Arrival struct {
	In     bool   `json:"in"`
	Needed []Need `json:"needed"` // Send these too, with the rest again.
}

// PasswordNew is a new password.
type PasswordNew struct {
	Password string `json:"password" min:"1" max:"1024"`
}

type (
	signIn      struct{ Body SignIn }
	passwordNew struct{ Body PasswordNew }
)

// exchange is a request and where its answer goes, for the two calls that
// set the cookie.
type exchange struct {
	r *http.Request
	w http.ResponseWriter
}

type exchangeKey struct{}

// Front goes around an app's calls, so that signing in can set the cookie.
// It leaves again when package api hands a call its request.
func Front(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), exchangeKey{}, exchange{r, w})))
	})
}

func exchangeOf(ctx context.Context) (exchange, error) {
	x, ok := ctx.Value(exchangeKey{}).(exchange)
	if !ok {
		return x, errors.New("door: door.Front does not stand around the calls")
	}
	return x, nil
}

func (d *Door) signIn(ctx context.Context, in signIn) (Arrival, error) {
	x, err := exchangeOf(ctx)
	if err != nil {
		return Arrival{}, err
	}
	if api.Unencrypted(x.r) {
		return Arrival{}, api.Refuse(TooStrongForHTTP, "People sign in over HTTPS only.")
	}
	name, err := access.NormalizeUsername(in.Body.Name)
	if err != nil {
		name = "" // nobody's: it goes the same way as a wrong one
	}
	if digest, ok := onetime.Recognise(in.Body.Password); ok {
		valid := false
		err := d.db.View(ctx, func(tx *bolttable.ReadTx) (err error) {
			_, _, valid, err = d.codeFor(tx, digest, name, d.now())
			return err
		})
		if err != nil {
			return Arrival{}, err
		}
		if valid {
			return d.signInByCode(ctx, x, name, digest, in.Body.NewPassword)
		}
	}
	return d.signInByPassword(ctx, x, name, in.Body)
}

// codeFor is the person a code lets in now, under the name they typed.
func (d *Door) codeFor(tx *bolttable.ReadTx, digest onetime.Digest, name string, now time.Time) (id int64, p person, ok bool, err error) {
	c, found, err := codes.Get(tx, digest[:])
	if err != nil || !found || !now.Before(c.Ends) {
		return 0, p, false, err
	}
	p, found, err = people.Get(tx, c.Person)
	if err != nil || !found || p.Off || p.Name != name {
		return 0, p, false, err
	}
	ok, err = d.makerStands(tx, c.MadeBy, c.Doing, p.Grant, now)
	return c.Person, p, ok, err
}

func (d *Door) signInByCode(ctx context.Context, x exchange, name string, digest onetime.Digest, password string) (Arrival, error) {
	if password == "" {
		return Arrival{Needed: []Need{NeedNewPassword}}, nil
	}
	hash, err := d.hashNew(ctx, password, name, "new_password")
	if err != nil {
		return Arrival{}, err
	}
	return d.arrive(ctx, x, "signed_in.code", func(c *change) (int64, person, error) {
		id, p, ok, err := d.codeFor(c.tx.Read(), digest, name, c.now)
		if err == nil && !ok {
			err = api.Refuse(WrongSignIn, "")
		}
		if err != nil {
			return 0, p, err
		}
		p.Password = hash.Reveal()
		p.Revision++
		if err := people.Put(c.tx, id, &p); err != nil {
			return 0, p, err
		}
		return id, p, c.signOut(id, 0) // the code goes with it
	})
}

func (d *Door) signInByPassword(ctx context.Context, x exchange, name string, in SignIn) (Arrival, error) {
	var stored string
	err := d.db.View(ctx, func(tx *bolttable.ReadTx) error {
		_, p, _, err := find(tx, peopleByName, []byte(name))
		stored = p.Password
		return err
	})
	if err != nil {
		return Arrival{}, err
	}
	hash := d.nobody
	if stored != "" {
		hash = access.NewHash(stored)
	}
	permit, err := d.hasher.ReserveAnonymous(ctx)
	if errors.Is(err, access.ErrHashBusy) {
		e := api.Refuse(Busy, "")
		e.RetryAfter = time.Second
		return Arrival{}, e
	}
	if err != nil {
		return Arrival{}, err
	}
	right, _, err := permit.Verify(in.Password, hash)
	if err != nil {
		return Arrival{}, err
	}
	if !right || stored == "" {
		return Arrival{}, api.Refuse(WrongSignIn, "")
	}
	if in.NewPassword != "" {
		return Arrival{}, field("new_password", "not_wanted")
	}
	return d.arrive(ctx, x, "signed_in.password", func(c *change) (int64, person, error) {
		id, p, found, err := find(c.tx.Read(), peopleByName, []byte(name))
		if err == nil && (!found || p.Off || p.Password != stored) {
			err = api.Refuse(WrongSignIn, "")
		}
		return id, p, err
	})
}

// arrive is the closing step of every sign-in: in one save it lets prove
// decide on what is stored now, ends the session this browser had, and
// begins the new one.
func (d *Door) arrive(ctx context.Context, x exchange, how string, prove func(*change) (int64, person, error)) (Arrival, error) {
	token, hash := access.GenerateSessionToken()
	err := d.change(ctx, func(c *change) error {
		id, p, err := prove(c)
		if err != nil {
			return err
		}
		if old := d.cookie.ReadCookie(x.r); old != "" {
			before, _, found, err := findRow(c.tx.Read(), sessionsByHash, access.SessionHash(old).Reveal())
			if err != nil {
				return err
			}
			if found {
				if _, err := sessions.Delete(c.tx, before); err != nil {
					return err
				}
				c.over = append(c.over, before)
			}
		}
		if err := sessions.Insert(c.tx, newID(), &session{Person: id, Hash: hash.Reveal(), SignedIn: c.now, Seen: c.now}); err != nil {
			return err
		}
		return c.note(how, entry{By: maker{Person: id}, Person: id, Name: p.Name})
	})
	if err != nil {
		return Arrival{}, err
	}
	d.cookie.SetCookie(x.w, token.Reveal(), int(sessionWhole/time.Second))
	return Arrival{In: true, Needed: []Need{}}, nil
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
		e := api.Refuse(Busy, "")
		e.RetryAfter = time.Second
		return hash, e
	}
	return hash, err
}

func (d *Door) signOutCall(ctx context.Context, _ none) (api.None, error) {
	x, err := exchangeOf(ctx)
	if err != nil {
		return api.None{}, err
	}
	err = d.save(ctx, api.SignedIn, func(c *change) error {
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
		d.cookie.ClearCookie(x.w)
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
	return api.None{}, d.save(ctx, rights.OwnSignIn, func(c *change) error {
		p := c.person
		p.Password = hash.Reveal()
		p.Revision++
		if err := people.Put(c.tx, c.id, &p); err != nil {
			return err
		}
		if err := c.signOut(c.id, c.session); err != nil {
			return err
		}
		return c.note("password.changed", entry{Person: c.id, Name: p.Name})
	})
}
