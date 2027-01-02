// Package mailsend sends the few mails that signing in needs: a link for a new
// password, the digits that confirm an address, an invitation, and a note after a
// change of somebody's sign-in. Mails about an app's own work are not for it.
//
// It speaks SMTP through Go's net/smtp, with TLS from the first byte, with STARTTLS,
// or in clear for a relay at home. A server that does not offer the encryption asked
// for gets nothing.
package mailsend
