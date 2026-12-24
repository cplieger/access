package door

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/cplieger/access/onetime"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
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
		switch {
		case isCode && len(pr.Saved) > 0 && bytes.Equal(digest[:], pr.Saved):
			pr.Authenticator, pr.Saved, pr.changed = "", nil, true
			if err := c.dropPasskeys(pr.id); err != nil {
				return err
			}
			if err := c.note("recovery_code.used", entry{By: maker{Person: pr.id}, Person: pr.id, Name: pr.Name}); err != nil {
				return err
			}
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
			return nil
		default:
			pr.needed = append(pr.needed, NeedPasskey)
			return nil
		}
	}
	if in.NewSecondFactor != nil && len(pr.needed) > 0 {
		return nil // it works once: looked at when the rest is there
	}
	switch in := in.NewSecondFactor; {
	case in == nil && !d.rules.Load().SecondFactor:
		return nil // nobody has to have one
	case in == nil:
		e, err := d.enrol(pr.id, pr.Name, c.now)
		if err == nil {
			e.Passkey, err = d.passkeyBegin(ctx, c.tx.Read(), pr.id, &pr.person, c.now)
		}
		pr.needed, pr.Enrolment = append(pr.needed, NeedNewSecondFactor), &e
		return err
	case in.Response != "" && d.passkeys == nil:
		return api.Refuse(NoPasskeys, "")
	case in.Response != "":
		if _, _, err := d.passkeyTake(c, pr.id, &pr.person, in.Ticket, in.Response); err != nil {
			return err
		}
		pr.RecoveryCode = pr.newSaved()
	default:
		if pr.RecoveryCode, err = d.take(&pr.person, pr.id, *in, "new_second_factor.", c.now); err != nil {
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
func (d *Door) enrol(id int64, name string, now time.Time) (Enrolment, error) {
	secret, ends := totp.NewSecret(), now.Add(enrolFor)
	ticket, err := d.sealUntil(enrolPurpose(id), secret, ends)
	return Enrolment{Secret: totp.Text(secret), URI: totp.URI(d.cookie.Name, name, secret), Ticket: ticket, Ends: ends}, err
}

// take gives p the authenticator app of a ticket and answers the recovery
// code that goes with it.
func (d *Door) take(p *person, id int64, e Enrolled, at string, now time.Time) (saved string, err error) {
	secret, err := d.openUntil(enrolPurpose(id), e.Ticket, now)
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
	err = d.read(ctx, rights.OwnSignIn, func(_ *bolttable.ReadTx, s *standing) error {
		e, err = d.enrol(s.id, s.person.Name, d.now())
		return err
	})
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
		if len(theirs) == 0 && d.rules.Load().SecondFactor {
			return api.Refuse(LastSecondFactor, "")
		}
		p.Authenticator, p.Step = "", 0
		if len(theirs) == 0 {
			p.Saved = nil
		}
		return nil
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
	return d.save(ctx, rights.OwnSignIn, func(c *change) error { return d.changeOwnIn(c, what, fn) })
}

func (d *Door) changeOwnIn(c *change, what string, fn func(*change, *person) error) error {
	p := c.person
	if err := fn(c, &p); err != nil {
		return err
	}
	p.Revision++
	if err := c.forgetBrowsers(c.id, &p); err != nil {
		return err
	}
	if err := people.Put(c.tx, c.id, &p); err != nil {
		return err
	}
	if err := c.signOut(c.id, c.session); err != nil {
		return err
	}
	if err := c.usedUp(); err != nil {
		return err
	}
	return c.note(what, entry{Person: c.id, Name: p.Name})
}
