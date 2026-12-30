package mailsend

import (
	"context"
	"time"
)

// Try sends a fixed text to the address to, for an owner who sets s up, and answers as
// [Deliver] does. app is the app's name as people read it.
func Try(ctx context.Context, s *Server, app, to string) error {
	return Deliver(ctx, s, &Message{
		Date: time.Now(), App: app, To: to,
		Subject: "A test from " + app,
		Text:    lines("This is a test. "+app+" can send mail to this address.", "You have nothing to do."),
	})
}
