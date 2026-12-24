package door

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/onetime"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
	"github.com/cplieger/go/core/sealed"
)

const enrolFor = 15 * time.Minute

// Enrolment is what goes into a new authenticator app.
type Enrolment struct {
	Secret string `json:"secret"` // To type in.
	URI    string `json:"uri"`    // To show as a picture.
	// Send it back with the first code the app shows.
	Ticket string    `json:"ticket"`
	Ends   time.Time `json:"ends"`
	// Or a passkey instead, where the browser and this address can.
	Passkey *PasskeyAsk `json:"passkey,omitempty"`
}

// Enrolled is the answer to an Enrolment.
type Enrolled struct {
	Ticket string `json:"ticket" min:"1" max:"4096"`
	Code   string `json:"code,omitempty" max:"64"` // As the app shows it.
	// The browser's answer, for a new passkey.
	Response string `json:"response,omitempty" max:"65536"`
}

// SavedCode is a recovery code to keep on paper. It is shown this once.
type SavedCode struct {
	RecoveryCode string `json:"recovery_code"`
}

type enrolled struct{ Body Enrolled }

// second asks for the second factor, inside the closing save: the one the
// person has, or a new one when they have none or lost it.
func (d *Door) second(ctx context.Context, c *change, pr *proof, in SignIn) error {
	theirs, err := under(c.tx.Read(), passkeysByPerson, number(pr.id))
	if err != nil {
		return err
	}
	if pr.Authenticator != "" || len(theirs) > 0 {
		digest, isCode := onetime.Recognise(in.SecondFactor)
		if !isCode || len(pr.Saved) == 0 || !bytes.Equal(digest[:], pr.Saved) {
			return d.showSecond(ctx, c, pr, in)
		}
		if err := c.lostSecond(pr); err != nil {
			return err
		}
	}
	switch {
	case in.NewSecondFactor != nil && len(pr.needed) > 0:
		return nil // it works once: looked at when the rest is there
	case in.NewSecondFactor != nil:
		return d.newSecond(c, pr, *in.NewSecondFactor)
	case d.rules.Load().SecondFactor:
		return d.askNewSecond(ctx, c, pr)
	}
	return nil // nobody has to have one
}

// showSecond looks at the second factor somebody has, or asks for it.
func (d *Door) showSecond(ctx context.Context, c *change, pr *proof, in SignIn) error {
	switch {
	case in.Passkey != nil:
		id, _, err := d.prove(ctx, c, *in.Passkey)
		if err == nil && id != pr.id {
			err = api.Refuse(WrongPasskey, "")
		}
		return err
	case in.SecondFactor != "":
		return d.match(c, pr, in.SecondFactor)
	case pr.Authenticator != "":
		pr.needed = append(pr.needed, NeedSecondFactor)
	default:
		pr.needed = append(pr.needed, NeedPasskey)
	}
	return nil
}

// lostSecond takes away the second factor of somebody who showed their saved
// recovery code. The code is used up.
func (c *change) lostSecond(pr *proof) error {
	pr.Authenticator, pr.Saved, pr.changed = "", nil, true
	if err := c.dropPasskeys(pr.id); err != nil {
		return err
	}
	return c.note("recovery_code.used", entry{By: maker{Person: pr.id}, Person: pr.id, Name: pr.Name})
}

func (d *Door) askNewSecond(ctx context.Context, c *change, pr *proof) error {
	e, err := d.enrolAgain(ctx, pr.id, &pr.person, c.now)
	if err == nil {
		e.Passkey, err = d.passkeyBegin(ctx, c.tx.Read(), pr.id, &pr.person, c.now)
	}
	pr.needed, pr.Enrolment = append(pr.needed, NeedNewSecondFactor), &e
	return err
}

// newSecond gives the person the passkey or the authenticator app of in,
// with a new recovery code.
func (d *Door) newSecond(c *change, pr *proof, in Enrolled) (err error) {
	switch {
	case in.Response != "" && d.passkeys == nil:
		return api.Refuse(NoPasskeys, "")
	case in.Response != "":
		if _, _, err = d.passkeyTake(c, pr.id, &pr.person, in.Ticket, in.Response); err != nil {
			return err
		}
		pr.RecoveryCode = pr.newSaved()
	default:
		if pr.RecoveryCode, err = d.take(&pr.person, pr.id, in, "new_second_factor.", c.now); err != nil {
			return err
		}
		if err := c.note("second_factor.added", entry{By: maker{Person: pr.id}, Person: pr.id, Name: pr.Name}); err != nil {
			return err
		}
	}
	pr.changed = true
	return nil
}

func (d *Door) match(c *change, pr *proof, typed string) error {
	if pr.Authenticator == "" {
		return api.Refuse(WrongSecond, "")
	}
	secret, err := d.sealer.Open(secretPurpose(pr.id), pr.Authenticator)
	if err != nil {
		// It stays demanded: a secret nobody can read must never count as
		// none. A one-time code that replaces it is the way out.
		d.log.Error("the secret of an authenticator app cannot be opened with this key", "person", pr.id)
		return api.Refuse(WrongSecond, "")
	}
	step, result := totp.Match(secret, typed, c.now, pr.Step)
	if result != totp.Matched {
		return api.Refuse(WrongSecond, "")
	}
	pr.Step = step
	return nil
}

// enrol makes a secret. It is kept in the ticket alone until a right code
// shows that the app has it.
func (d *Door) enrol(id int64, p *person, now time.Time) (Enrolment, error) {
	secret, ends := totp.NewSecret(), now.Add(enrolFor)
	ticket, err := d.sealUntil(enrolPurpose(id, p), append(binary.BigEndian.AppendUint64(nil, uint64(ends.Unix())), secret...), ends) //nolint:gosec // after 1970
	return d.shownEnrolment(p, ticket, secret, ends), err
}

func (d *Door) shownEnrolment(p *person, ticket string, secret []byte, ends time.Time) Enrolment {
	return Enrolment{Secret: totp.Text(secret), URI: totp.URI(d.cookie.Name, p.Name, secret), Ticket: ticket, Ends: ends}
}

func (d *Door) openEnrolment(id int64, p *person, ticket string, now time.Time) (secret []byte, ends time.Time, err error) {
	b, err := d.openUntil(enrolPurpose(id, p), ticket, now)
	if err != nil {
		return nil, ends, err
	}
	if len(b) != 8+totp.SecretBytes {
		return nil, ends, sealed.ErrInvalid
	}
	return b[8:], time.Unix(int64(binary.BigEndian.Uint64(b)), 0).UTC(), nil //nolint:gosec // written above
}

// enrolAgain is the enrolment this browser was given already, so that a
// phone that dropped the page while its owner was in the authenticator app
// still fits. Another browser gets another secret: whoever else has the
// one-time code must not learn the one the person is adding.
func (d *Door) enrolAgain(ctx context.Context, id int64, p *person, now time.Time) (Enrolment, error) {
	k := d.enrolCookie()
	ticket := k.ReadCookie(api.Request(ctx))
	if secret, ends, err := d.openEnrolment(id, p, ticket, now); err == nil {
		return d.shownEnrolment(p, ticket, secret, ends), nil
	}
	return d.enrol(id, p, now)
}

func (d *Door) enrolCookie() access.CookieConfig {
	return access.CookieConfig{Name: d.cookie.Name + "_enrol", SameSite: http.SameSiteLaxMode}
}

func (d *Door) keepEnrolment(ctx context.Context, e *Enrolment) error {
	k := d.enrolCookie()
	return api.SetCookie(ctx, k.Cookie(e.Ticket, int(enrolFor/time.Second)))
}

// take gives p the authenticator app of a ticket and answers the recovery
// code that goes with it.
func (d *Door) take(p *person, id int64, e Enrolled, at string, now time.Time) (saved string, err error) {
	secret, _, err := d.openEnrolment(id, p, e.Ticket, now)
	if errors.Is(err, errEnded) {
		return "", api.Refuse(EnrolmentOver, "")
	}
	if err != nil {
		return "", field(at+"ticket", "invalid")
	}
	step, result := totp.Match(secret, e.Code, now, 0)
	if result != totp.Matched {
		return "", api.Refuse(WrongSecond, "")
	}
	if p.Authenticator, err = d.sealer.Seal(secretPurpose(id), secret); err != nil {
		return "", err
	}
	p.Step = step
	return p.newSaved(), nil
}

func (p *person) newSaved() string {
	shown, digest := onetime.New()
	p.Saved = digest[:]
	return shown.Reveal()
}

func (d *Door) authenticatorBegin(ctx context.Context, _ none) (e Enrolment, err error) {
	err = d.read(ctx, rights.OwnSignIn, func(_ *bolttable.ReadTx, s *standing) (err error) {
		e, err = d.enrolAgain(ctx, s.id, &s.person, d.now())
		return err
	})
	if err == nil {
		err = d.keepEnrolment(ctx, &e)
	}
	return e, err
}

func (d *Door) authenticatorSave(ctx context.Context, in enrolled) (out SavedCode, err error) {
	err = d.changeOwn(ctx, "second_factor.changed", func(c *change, p *person) error {
		out.RecoveryCode, err = d.take(p, c.id, in.Body, "", c.now)
		return err
	})
	return out, err
}

func (d *Door) authenticatorRemove(ctx context.Context, _ none) (api.None, error) {
	return api.None{}, d.changeOwn(ctx, "second_factor.removed", func(c *change, p *person) error {
		theirs, err := under(c.tx.Read(), passkeysByPerson, number(c.id))
		if err != nil {
			return err
		}
		p.Authenticator, p.Step = "", 0
		if len(theirs) == 0 {
			p.Saved = nil
		}
		return d.staysIn(c, p)
	})
}

func (d *Door) recoveryCode(ctx context.Context, _ none) (out SavedCode, err error) {
	err = d.changeOwn(ctx, "recovery_code.made", func(_ *change, p *person) error {
		out.RecoveryCode = p.newSaved()
		return nil
	})
	return out, err
}

// changeOwn changes the caller's own sign-in: what else was open for them
// ends, and the next such change asks for a sign-in again.
func (d *Door) changeOwn(ctx context.Context, what string, fn func(*change, *person) error) error {
	var c *change
	if err := d.save(ctx, rights.OwnSignIn, func(now *change) error { c = now; return d.changeOwnIn(c, what, fn) }); err != nil {
		return err
	}
	return d.remember(ctx, c.id, &c.person, c.now) // this browser stays a known one
}

func (d *Door) changeOwnIn(c *change, what string, fn func(*change, *person) error) error {
	p := &c.person
	if err := fn(c, p); err != nil {
		return err
	}
	p.Revision++
	if err := c.forgetBrowsers(c.id, p); err != nil {
		return err
	}
	if err := people.Put(c.tx, c.id, p); err != nil {
		return err
	}
	if err := errors.Join(c.signOut(c.id, c.session), c.dropCodes(c.id)); err != nil {
		return err
	}
	if err := c.usedUp(); err != nil {
		return err
	}
	return c.note(what, entry{Person: c.id, Name: p.Name})
}
