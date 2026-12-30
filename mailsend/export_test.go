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

// HasWords reports whether a note about k says what happened.
func HasWords(k account.EventKind) bool { _, ok := changes[k]; return ok }
