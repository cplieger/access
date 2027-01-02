package account

import (
	"errors"
	"fmt"
	"time"

	"github.com/cplieger/go/core/masked"
)

// Mailer sends the mails of the sign-in; package mailsend has one.
type Mailer interface {
	// Hold keeps room for one letter of the kind k, or refuses, so that nothing is
	// stored that depends on a mail nobody takes. send hands the letter over and returns
	// at once, before it has gone out; with nil it gives the room back. Its first call
	// counts alone. The letter may be a LetterNoPassword where k is LetterPasswordLink, and
	// a LetterMore where it is LetterChange. A Mailer that has no page for the letter's link
	// answers [ErrNoPage].
	Hold(k LetterKind) (send func(*Letter), err error)
}

// LetterKind is what a Letter is for.
type LetterKind string

// The kinds.
const (
	LetterPasswordLink LetterKind = "password_link" // the link for a new password
	LetterNoPassword   LetterKind = "no_password"   // asked for one, and the account has a passkey alone
	LetterAddressCode  LetterKind = "address_code"  // the digits that confirm an address
	LetterInvitation   LetterKind = "invitation"
	LetterChange       LetterKind = "change" // a note after a change of the person's sign-in
	LetterMore         LetterKind = "more"   // the last note of an hour: more happened
)

// Letter is one mail to one person, before it has words.
type Letter struct {
	// Until is when what the letter holds ends; it is not sent after it. Zero for a
	// note, which always says something true.
	Until time.Time
	// At is when a LetterChange's change was made.
	At   time.Time
	Kind LetterKind
	To   string
	// Origin is the app's address, "https://host[:port]", which every link begins with.
	Origin string
	// Secret is what a link carries, or the digits of a LetterAddressCode.
	Secret masked.Secret
	// Change is what a LetterChange is about, and Browser what the browser it was made
	// in says of itself.
	Change  EventKind
	Browser string
	// By is who made the change, as Activity says it. In a LetterPasswordLink it is
	// ByAdmin where an admin opened the way back and the old password is gone, and empty
	// where somebody asked for the link.
	By ActivityBy
	// Done, when set, is called once: with nil when a server took the mail, else with
	// why it never will. It must not block.
	Done func(error)
}

// holdMail is Hold of the app's Mailer, refused as ErrMailOff or ErrMailBusy.
func (s *Service) holdMail(k LetterKind) (send func(*Letter), err error) {
	send, err = s.mailer.Hold(k)
	if err != nil && !errors.Is(err, ErrMailOff) {
		err = fmt.Errorf("%w: %w", ErrMailBusy, err)
	}
	return send, err
}
