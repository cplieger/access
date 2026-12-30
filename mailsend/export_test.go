package mailsend

import "time"

// ShortGreeting lets a test wait less for a server that says nothing.
func ShortGreeting(d time.Duration) (restore func()) {
	was := greetingWait
	greetingWait = d
	return func() { greetingWait = was }
}

// Encode is m as it goes over the wire.
func Encode(m *Message, from string) []byte { return m.encode(from) }
