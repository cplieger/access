package mailsend

import (
	"context"
	"time"

	"github.com/cplieger/access/account"
)

// ShortGreeting lets a test wait less for a server that says nothing.
func ShortGreeting(d time.Duration) (restore func()) {
	was := greetingWait
	greetingWait = d
	return func() { greetingWait = was }
}

// Encode is m as it goes over the wire.
func Encode(m *Message, from string) []byte { return m.encode(from) }

// Delivering makes s hand each mail to deliver in place of a server.
func Delivering(s *Sender, deliver func(context.Context, *Server, *Message) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deliver = deliver
}

// Words is l as s writes it.
func Words(s *Sender, l *account.Letter) Message { return s.message(l) }

// AboutRecipient is e as an answer to RCPT.
func AboutRecipient(e *Error) *Error { e.recipient = true; return e }

// ShortGoodbye lets a test wait less for a server that has taken a mail.
func ShortGoodbye(d time.Duration) (restore func()) {
	was := goodbyeWait
	goodbyeWait = d
	return func() { goodbyeWait = was }
}
