package account

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

// invitesAnHour is how many invites by mail one person gives, by themselves and by their
// keys, so that nobody sends the app's mail to the world.
const invitesAnHour = 50

// Delivery is how an invite gets to its person.
type Delivery string

// The deliveries.
const (
	DeliverLink Delivery = "link" // whoever gives it hands the link over
	DeliverMail Delivery = "mail" // it goes to the address, and nobody else sees it
)

// InviteMail is how the mail of an invite is doing.
type InviteMail string

// The states.
const (
	InviteMailWaiting InviteMail = "waiting"
	InviteMailSent    InviteMail = "sent"   // a server has taken it
	InviteMailFailed  InviteMail = "failed" // none ever will
	// InviteMailUnknown is one from before the app was started: what waited then is lost.
	InviteMailUnknown InviteMail = "unknown"
)

var (
	// ErrMailOff is a mail asked of an app that sends none now: Rules.Mail is off, the
	// app has no address, or its Mailer has no page for this letter.
	ErrMailOff = errors.New("account: the app sends no mail now")
	// ErrNoPage is what a Mailer answers for a letter whose link has no page. It is an
	// ErrMailOff.
	ErrNoPage = fmt.Errorf("%w: no page for the link of this letter", ErrMailOff)
)

// SendInvite sends the live invite whose ID is id to its address, for the principals and
// under the checks of CreateInvite and RevokeInvite: another one takes its place, with
// the same name, rights and length, given by p, and the link from before ends.
func (s *Service) SendInvite(ctx context.Context, p access.Principal, id string) (IssuedToken, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return IssuedToken{}, err
	}
	if admitErr := s.admitUserAdmin(r, As(p)); admitErr != nil {
		return IssuedToken{}, admitErr
	}
	return s.mailInvite(ctx, r, p, func(tx Tx, j *journal, rec *access.OneTimeToken) error {
		old, takeErr := s.takeInviteIn(ctx, tx, j, r, p, id)
		if takeErr != nil {
			return takeErr
		}
		rec.Rights, rec.Username = old.Rights, old.Username
		rec.ExpiresAt = rec.CreatedAt.Add(old.ExpiresAt.Sub(old.CreatedAt))
		return s.inviteIn(ctx, tx, j, r, p, rec)
	})
}

// mailInvite stores what give makes of a new invite and mails it. One that finds no
// room in the Mailer is taken back.
func (s *Service) mailInvite(ctx context.Context, r opRules, p access.Principal, give func(tx Tx, j *journal, rec *access.OneTimeToken) error) (IssuedToken, error) {
	if !mailOn(&r.Rules) {
		return IssuedToken{}, ErrMailOff
	}
	now, giver := s.now(), p.User.ID
	if again := s.inviteMails.share.take(giver, now); again.After(now) {
		return IssuedToken{}, &ratelimit.RefusedError{Dimension: "invite_mail", RetryAfter: again.Sub(now)}
	}
	plaintext, base := access.NewOneTimeToken(access.PurposeInvite, defaultInviteTTL, now)
	base.Mailed = true
	var rec access.OneTimeToken
	if err := s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		rec = base
		return give(tx, j, &rec)
	}); err != nil {
		s.inviteMails.share.giveBack(giver, now)
		return IssuedToken{}, err
	}
	s.inviteMails.set(rec.ID, InviteMailWaiting, rec.ExpiresAt)
	err := s.mailer.Send(Letter{
		Kind: LetterInvitation, To: rec.Username, Origin: r.HTTPSOrigin, Secret: plaintext, Until: rec.ExpiresAt,
		Done: func(err error) {
			s.inviteMails.set(rec.ID, mailStateOf(err), rec.ExpiresAt)
		},
	})
	if err == nil {
		return IssuedToken{ExpiresAt: rec.ExpiresAt, ID: rec.ID}, nil
	}
	s.inviteMails.share.giveBack(giver, now)
	refusal := ErrMailBusy
	if errors.Is(err, ErrMailOff) {
		refusal = ErrMailOff
	}
	return IssuedToken{}, errors.Join(fmt.Errorf("%w: %w", refusal, err), s.RevokeInvite(ctx, p, rec.ID))
}

// mailStateOf is what a Letter's Done says of its mail.
func mailStateOf(err error) InviteMail {
	if err != nil {
		return InviteMailFailed
	}
	return InviteMailSent
}

// inviteMails keeps, in memory, how the mail of each invite is doing.
type inviteMails struct {
	of    map[string]inviteMail
	share mailShare
	mu    sync.Mutex
}

type inviteMail struct {
	until time.Time // the invite's end
	state InviteMail
}

func (m *inviteMails) set(id string, state InviteMail, until time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.of == nil {
		m.of = map[string]inviteMail{}
	}
	m.of[id] = inviteMail{until, state}
}

// about is how the mail of tok is doing, empty for one that went by no mail.
func (m *inviteMails) about(tok *access.OneTimeToken) InviteMail {
	if !tok.Mailed {
		return ""
	}
	return m.state(tok.ID)
}

func (m *inviteMails) state(id string) InviteMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now, known := m.of[id]; known {
		return now.state
	}
	return InviteMailUnknown
}

func (m *inviteMails) prune(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.of, func(_ string, i inviteMail) bool { return !now.Before(i.until) })
	m.share.prune(now)
}
