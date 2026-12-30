package account

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/cplieger/access"
)

// Factors is what somebody has beside a password, for the admin who helps them.
type Factors struct {
	Passkeys     []access.PasskeyCredential
	TOTP         bool
	RecoveryCode bool
}

// Factors answers what userID's account has, for a principal that lists users
// (Service.Users); ErrNotFound for nobody.
func (s *Service) Factors(ctx context.Context, p access.Principal, userID int64) (Factors, error) {
	if _, err := s.beginOver(p.Secure); err != nil {
		return Factors{}, err
	}
	if err := admitKey(p, access.RightUsers, func() error { return nil }); err != nil {
		return Factors{}, err
	}
	if err := s.authorize(ctx, Decision{Op: OpListUsers, Actor: As(p)}); err != nil {
		return Factors{}, err
	}
	return read(ctx, s, func(tx Tx) (Factors, error) {
		_, found, err := tx.UserByID(ctx, userID)
		if err != nil {
			return Factors{}, err
		}
		if !found {
			return Factors{}, refuse(ErrNotFound)
		}
		return factorsIn(ctx, tx, userID)
	})
}

func factorsIn(ctx context.Context, tx Tx, userID int64) (out Factors, err error) {
	if _, out.TOTP, err = tx.TOTPByUserID(ctx, userID); err != nil {
		return Factors{}, err
	}
	if _, out.RecoveryCode, err = tx.RecoveryCodeByUserID(ctx, userID); err != nil {
		return Factors{}, err
	}
	out.Passkeys, err = tx.PasskeysByUserID(ctx, userID)
	return out, err
}

// Lost is what somebody has lost, with their phone or their only key.
type Lost struct {
	Passkeys     []int64 // the IDs in Factors
	TOTP         bool
	RecoveryCode bool
	// KeepKeys keeps their API keys and the invites they gave, which end otherwise.
	KeepKeys bool
}

// WayBack is how somebody gets in again, one of the two.
type WayBack struct {
	// Mail is how the mail with a link for a new password or passkey is doing, on its
	// way to their confirmed address; empty when none went.
	Mail InviteMail
	// Temporary is a temporary password to hand over, for somebody no mail can reach.
	Temporary IssuedTemporaryPassword
}

// RemoveFactors is the admin's button for a lost phone: it takes what userID has lost
// and, in the same write, opens the way back, since one without the other shuts them
// out. Every sign-in, every known browser and the password end. What is left of a second
// factor stays and is asked for.
//
// It asks what GiveTemporaryPassword asks and refuses whom that refuses: whoever does it
// can get into the account. Something the person has not is ErrNotFound. With nothing
// lost it opens the way once more for somebody who has no way in, such as after a mail
// that never came, and is ErrNoChange for anybody else.
func (s *Service) RemoveFactors(ctx context.Context, p access.Principal, userID int64, lost Lost) (WayBack, error) {
	r, iss, err := s.beginHelp(ctx, p, lost.KeepKeys)
	if err != nil {
		return WayBack{}, err
	}
	// Room comes first, since what it takes away and the way back are one.
	send, busy := s.holdBack()
	defer send(nil)
	var link *Letter
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		link = nil
		now, inErr := s.rulesNowIn(ctx, tx) // an owner may have switched mail off since
		if inErr != nil {
			return inErr
		}
		a, target, mode, inErr := s.helpedIn(ctx, tx, now, p, userID)
		if inErr != nil {
			return inErr
		}
		if takeErr := s.takeLostIn(ctx, tx, j, target, &lost, eventActor(a)); takeErr != nil {
			return takeErr
		}
		if !reachable(&now.Rules, target) {
			return s.issueWriteIn(ctx, tx, j, now, a, target, iss, mode)
		}
		if busy != nil {
			return refuse(busy)
		}
		link, inErr = s.linkBackIn(ctx, tx, j, now, target, iss, eventActor(a))
		return inErr
	})
	if err != nil {
		return WayBack{}, err
	}
	if link == nil {
		return WayBack{Temporary: s.issuedTo(&r.Rules, userID, iss)}, nil
	}
	s.pending.dropUser(userID)
	link.Done = s.linkMails.begin(strconv.FormatInt(userID, 10), link.Until)
	send(link)
	return WayBack{Mail: InviteMailWaiting}, nil
}

// holdBack keeps room for the link of a way back, or answers ErrMailBusy. In an app that
// sends no mail, and without room, send does nothing.
func (s *Service) holdBack() (send func(*Letter), busy error) {
	send = func(*Letter) {}
	if s.mailer == nil {
		return send, nil
	}
	held, err := s.mailer.Hold(LetterPasswordLink)
	if err != nil {
		return send, fmt.Errorf("%w: %w", ErrMailBusy, err)
	}
	return held, nil
}

// reachable reports whether a link for a new password reaches u by mail: a confirmed
// address of somebody who signs in here alone. Whoever is linked too gets a temporary
// password, since their account is the provider's once they have no other way in.
func reachable(r *Rules, u *access.User) bool {
	return mailOn(r) && !u.ConfirmedAt.IsZero() && u.OIDC.IsZero()
}

// fits refuses, against what u has, a code they have not, and nothing at all for
// somebody who has a way in.
func (l *Lost) fits(u *access.User, has *Factors) error {
	switch {
	case l.TOTP && !has.TOTP, l.RecoveryCode && !has.RecoveryCode:
		return refuse(ErrNotFound)
	case l.TOTP, l.RecoveryCode, len(l.Passkeys) > 0, u.PasswordHash.IsZero() && len(has.Passkeys) == 0:
		return nil
	}
	return refuse(ErrNoChange)
}

// takeLostIn deletes lost from u's account, and every browser it knows.
func (s *Service) takeLostIn(ctx context.Context, tx Tx, j *journal, u *access.User, lost *Lost, actor EventActor) error {
	has, err := factorsIn(ctx, tx, u.ID)
	if err != nil {
		return err
	}
	if err := lost.fits(u, &has); err != nil {
		return err
	}
	if err := s.takeCodesIn(ctx, tx, u, lost); err != nil {
		return err
	}
	if lost.TOTP || lost.RecoveryCode {
		j.add(Event{Kind: EventSecondFactorReset, At: s.now(), UserID: u.ID, Actor: actor})
	}
	ids := slices.Clone(lost.Passkeys)
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		if err := refusedBy(tx.DeletePasskey(ctx, access.PasskeyRef{ID: id, UserID: u.ID}), ErrNotFound); err != nil {
			return err
		}
		j.add(Event{Kind: EventPasskeyRemoved, At: s.now(), UserID: u.ID, PasskeyID: id, Actor: actor})
	}
	return dropBrowsersIn(ctx, tx, u.ID)
}

// takeCodesIn deletes the authenticator app and the recovery code that lost names, each
// with its failure records.
func (s *Service) takeCodesIn(ctx context.Context, tx Tx, u *access.User, lost *Lost) error {
	var gone []access.Method
	if lost.TOTP {
		if err := tx.DeleteTOTP(ctx, u.ID); err != nil {
			return err
		}
		gone = append(gone, access.MethodTOTP)
	}
	if lost.RecoveryCode {
		if err := tx.DeleteRecoveryCode(ctx, u.ID); err != nil {
			return err
		}
		gone = append(gone, access.MethodRecoveryCode)
	}
	if len(gone) == 0 {
		return nil
	}
	return tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.ID, u.Username), gone)
}

// dropBrowsersIn forgets every browser the account of userID knows.
func dropBrowsersIn(ctx context.Context, tx Tx, userID int64) error {
	browsers, err := tx.BrowsersByUserID(ctx, userID)
	if err != nil {
		return err
	}
	for i := range browsers {
		if err := tx.DeleteBrowser(ctx, access.BrowserRef{ID: browsers[i].ID, UserID: userID}); err != nil {
			return err
		}
	}
	return nil
}

// linkBackIn is issueWriteIn with a link to u's address in place of a temporary
// password.
func (s *Service) linkBackIn(ctx context.Context, tx Tx, j *journal, r opRules, u *access.User, iss *tempIssue, actor EventActor) (*Letter, error) {
	endRecoveries(u) // every link and temporary password from before
	u.UpdatedAt = s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return nil, err
	}
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil {
		return nil, err
	}
	if err := s.clearLocalIn(ctx, tx, u, false, false); err != nil {
		return nil, err
	}
	secret, rec, err := storeLinkIn(ctx, tx, u, s.now())
	if err != nil {
		return nil, err
	}
	j.add(Event{Kind: EventPasswordLinkSent, At: s.now(), UserID: u.ID, Actor: actor})
	if err := s.revokeForIssueIn(ctx, tx, j, u, iss, actor); err != nil {
		return nil, err
	}
	return &Letter{Kind: LetterPasswordLink, By: ByAdmin, To: u.Username, Origin: r.HTTPSOrigin, Secret: secret, Until: rec.ExpiresAt}, s.openAgainIn(ctx, tx, r, u)
}
