package account

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
)

const (
	// digitsLive, digitsTries and six digits stay under what NIST SP 800-63B-4
	// §3.2.2 and §4.2.1.2 allow a code of that length.
	digitsLive  = 10 * time.Minute
	digitsTries = 5
	digitsPause = time.Minute
	digitsADay  = 10
)

// ErrMailBusy is a mail that found no room: too many wait already. Nothing was sent.
var ErrMailBusy = errors.New("account: too many mails wait to be sent")

// AddressWaiting is an address of the user's own that digits are on their way to.
type AddressWaiting struct {
	EndsAt  time.Time // the digits work until then
	AgainAt time.Time // new ones can be asked for from then on
	Address string
	// TriesLeft is how many wrong tries are left before the digits end.
	TriesLeft int
	// Failed is whether the mail never reached a server that took it.
	Failed bool
}

// BeginAddress begins to give p's user the address name, or to confirm the one they
// have: six digits go there, and FinishAddress takes them (Me.AddressWaiting). New ones
// end those from before. While no mail can be sent, a new address is theirs at once,
// unconfirmed.
//
// p is a full session with a recent sign-in, and its user signs in here
// (ErrSSOOnly). An address somebody else has is told after the digits, by
// ErrUsernameTaken, since whoever has them has the mailbox. One mail a minute and ten a
// day go out for a user, else a *ratelimit.RefusedError.
func (s *Service) BeginAddress(ctx context.Context, c Client, p access.Principal, name string) (Me, error) {
	r, _, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return Me{}, err
	}
	address, err := canonicalAddress(strings.TrimSpace(name))
	if err != nil {
		return Me{}, err
	}
	var me Me
	if !r.Mail {
		err = s.change(ctx, by(As(p)).within(s.recentAuth, r), func(tx Tx, j *journal) error {
			u, inErr := s.addresseeIn(ctx, tx, p)
			if inErr != nil {
				return inErr
			}
			if setErr := s.setAddressIn(ctx, tx, j, u, address, time.Time{}, eventActor(As(p))); setErr != nil {
				return setErr
			}
			me, inErr = s.meIn(ctx, tx, r, c, u, p)
			return inErr
		})
		return me, err
	}
	me, err = read(ctx, s, func(tx Tx) (Me, error) {
		u, inErr := s.addresseeIn(ctx, tx, p)
		if inErr != nil {
			return Me{}, inErr
		}
		return s.meIn(ctx, tx, r, c, u, p)
	})
	if err != nil || me.User.Username == address && !me.User.ConfirmedAt.IsZero() {
		return me, err
	}
	me.AddressWaiting, err = s.sendDigits(&r.Rules, p, me.User.Username, address)
	return me, err
}

// sendDigits sends new digits for p's user, who has the address from, to address.
func (s *Service) sendDigits(r *Rules, p access.Principal, from, address string) (*AddressWaiting, error) {
	send, err := s.holdMail(LetterAddressCode)
	if err != nil { // the digits from before still work
		return nil, err
	}
	defer send(nil)
	now, userID := s.now(), p.User.ID
	if again := s.digits.share.take(userID, now); again.After(now) {
		return nil, &ratelimit.RefusedError{Dimension: "address_mail", RetryAfter: again.Sub(now)}
	}
	d := &digitsFor{code: newDigits(), session: p.SessionID, from: from, view: AddressWaiting{Address: address, EndsAt: now.Add(digitsLive), AgainAt: s.digits.share.next(userID, now), TriesLeft: digitsTries}}
	s.digits.put(userID, d)
	send(&Letter{
		Kind: LetterAddressCode, To: address, Origin: r.HTTPSOrigin, Secret: d.code, Until: d.view.EndsAt,
		Done: func(err error) {
			if err != nil {
				s.digits.failed(d)
				s.digits.share.giveBack(userID, now)
			}
		},
	})
	return s.digits.waiting(userID, p.SessionID, now), nil
}

// FinishAddress gives p's user the address that code, the digits, was sent to,
// confirmed. A wrong code, and one that has ended, is a *CodeError; the session, the
// recent sign-in and everything BeginAddress asked are asked again.
func (s *Service) FinishAddress(ctx context.Context, c Client, p access.Principal, code string) (Me, error) {
	r, _, err := s.beginRecentSession(c.Secure && p.Secure, p)
	if err != nil {
		return Me{}, err
	}
	typed, ok := sixDigits(code)
	if !ok {
		return Me{}, &MalformedError{Field: fieldCode}
	}
	d, err := s.digits.try(p.User.ID, p.SessionID, typed, s.now())
	if err != nil {
		return Me{}, err
	}
	var me Me
	err = s.change(ctx, by(As(p)).within(s.recentAuth, r), func(tx Tx, j *journal) error {
		u, inErr := s.addresseeIn(ctx, tx, p)
		if inErr != nil {
			return inErr
		}
		if u.Username != d.from { // somebody changed it since
			return refuse(&CodeError{Reason: ReasonCodeExpired})
		}
		if setErr := s.setAddressIn(ctx, tx, j, u, d.view.Address, s.now(), eventActor(As(p))); setErr != nil {
			return setErr
		}
		me, inErr = s.meIn(ctx, tx, r, c, u, p)
		return inErr
	})
	if err != nil {
		if !errors.Is(err, ErrUsernameTaken) && !errors.Is(err, ErrCodeInvalid) { // such as the store's: they work again
			s.digits.back(p.User.ID, d)
		}
		return Me{}, err
	}
	return me, nil
}

// addresseeIn is p's own user inside tx, whose address is theirs to change.
func (s *Service) addresseeIn(ctx context.Context, tx Tx, p access.Principal) (*access.User, error) {
	u, _, err := s.ownSessionIn(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	own, err := signsInHere(ctx, tx, u)
	if err == nil && !own {
		err = refuse(ErrSSOOnly)
	}
	return u, err
}

// setAddressIn gives u address inside tx, confirmed at that time or, with the zero one,
// not. It writes nothing where nothing changes.
func (s *Service) setAddressIn(ctx context.Context, tx Tx, j *journal, u *access.User, address string, confirmed time.Time, actor EventActor) error {
	former := u.Username
	if former == address && confirmed.IsZero() {
		return nil
	}
	if former != address {
		j.renames(u)
		u.RecoveryGeneration++ // no link to an address from before works again
	}
	now := s.now()
	u.Username, u.ConfirmedAt, u.UpdatedAt = address, confirmed, now
	if err := tx.UpdateUser(ctx, u); err != nil {
		return refusedBy(err, ErrUsernameTaken)
	}
	if former != address {
		j.add(Event{Kind: EventUserRenamed, At: now, UserID: u.ID, Actor: actor})
		j.entries[len(j.entries)-1].FormerName = former
	}
	if !confirmed.IsZero() {
		j.add(Event{Kind: EventAddressConfirmed, At: now, UserID: u.ID, Actor: actor})
	}
	return nil
}

// newDigits is six random digits.
func newDigits() access.Secret {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic("account: crypto/rand failed: " + err.Error()) // it never does (Go 1.24)
	}
	return access.NewSecret(fmt.Sprintf("%06d", n))
}

// sixDigits is code without its spaces, and whether that is six ASCII digits.
func sixDigits(code string) (string, bool) {
	code = strings.ReplaceAll(code, " ", "")
	return code, len(code) == 6 && strings.Trim(code, "0123456789") == ""
}

// digitsOnTheWay holds, in memory, the digits each user waits for.
type digitsOnTheWay struct {
	of    map[int64]*digitsFor
	share mailShare
	mu    sync.Mutex
}

type digitsFor struct {
	code    access.Secret
	session string // which asked for them; its cookie may have changed since
	from    string // the address the user had
	view    AddressWaiting
}

func (d *digitsOnTheWay) put(userID int64, w *digitsFor) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.of == nil {
		d.of = map[int64]*digitsFor{}
	}
	d.of[userID] = w
}

// back puts w back after try has taken it, unless newer digits are there.
func (d *digitsOnTheWay) back(userID int64, w *digitsFor) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.of[userID] == nil {
		d.of[userID] = w
	}
}

func (d *digitsOnTheWay) failed(w *digitsFor) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w.view.Failed = true
}

// waiting is what userID's session waits for at now, nil for nothing.
func (d *digitsOnTheWay) waiting(userID int64, session string, now time.Time) *AddressWaiting {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.liveLocked(userID, session, now)
	if w == nil {
		return nil
	}
	view := w.view
	return &view
}

func (d *digitsOnTheWay) liveLocked(userID int64, session string, now time.Time) *digitsFor {
	w := d.of[userID]
	if w == nil || w.session != session || !now.Before(w.view.EndsAt) {
		return nil
	}
	return w
}

// try takes what userID's session waits for when code is right, so that it works once,
// and counts it when it is wrong: the last wrong one ends the digits.
func (d *digitsOnTheWay) try(userID int64, session, code string, now time.Time) (*digitsFor, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.liveLocked(userID, session, now)
	if w == nil {
		return nil, &CodeError{Reason: ReasonCodeExpired}
	}
	if subtle.ConstantTimeCompare([]byte(code), []byte(w.code.Reveal())) == 1 {
		delete(d.of, userID)
		return w, nil
	}
	w.view.TriesLeft--
	if w.view.TriesLeft == 0 {
		delete(d.of, userID)
	}
	return nil, &CodeError{Reason: ReasonCodeInvalid}
}

func (d *digitsOnTheWay) prune(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	maps.DeleteFunc(d.of, func(_ int64, w *digitsFor) bool { return !now.Before(w.view.EndsAt) })
	d.share.prune(now)
}
