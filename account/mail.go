package account

import (
	"time"

	"github.com/cplieger/access"
)

// Mailer sends the mails of the sign-in; package mailsend has one. Send returns at
// once, before the mail has gone out, and refuses only for want of room.
type Mailer interface {
	Send(l Letter) error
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
	Secret access.Secret
	// Change is what a LetterChange is about, Browser what the browser it was made in
	// says of itself, and By who made it, as Activity says it.
	Change  EventKind
	Browser string
	By      ActivityBy
	// Done, when set, is called once: with nil when a server took the mail, else with
	// why it never will. It must not block.
	Done func(error)
}
