package mailsend

import (
	"strings"
	"time"

	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/textsafe"
)

// validPage reports whether p is a local path with a fragment that a secret follows.
func validPage(p string) bool {
	path, fragment, has := strings.Cut(p, "#")
	return has && strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && !strings.Contains(fragment, "#") && !strings.ContainsFunc(p, func(c rune) bool { return c <= ' ' || c > '~' })
}

const when = "2 January 2006, 15:04 MST"

// message is l in words. They name nobody but the reader, and a note has no link that
// does something by itself.
func (s *Sender) message(l *account.Letter) Message {
	app := s.cfg.App
	m := Message{Date: time.Now(), App: app, To: l.To}
	at, where := app, ""
	if l.Origin != "" { // an app at home may have no address yet
		at, where = app+" ("+l.Origin+")", " at "+l.Origin
	}
	until := l.Until.Format(when)
	switch l.Kind {
	case account.LetterPasswordLink:
		m.Subject = "A new password for " + app
		if l.By == account.ByAdmin {
			m.Text = lines(
				"An admin opened a new way into your account at "+at+". Open this link and press Continue, and choose a new password or passkey:",
				l.Origin+s.cfg.Pages.Password+l.Secret.Reveal(),
				"The link works once, until "+until+".",
				"Your old password works no more, and every sign-in has ended. If you did not ask for this, ask whoever runs "+app+".",
			)
			break
		}
		m.Text = lines(
			"Somebody asked for a new password for your account at "+at+". If that was you, open this link and press Continue:",
			l.Origin+s.cfg.Pages.Password+l.Secret.Reveal(),
			"The link works once, until "+until+".",
			"If it was not you, do nothing. Your password stays as it is.",
		)
	case account.LetterNoPassword:
		m.Subject = "Signing in to " + app
		m.Text = lines(
			"Somebody asked for a new password for your account at "+at+". Your account has no password: you sign in with a passkey.",
			"If you have lost it, ask whoever runs "+app+".",
			"If it was not you who asked, do nothing.",
		)
	case account.LetterAddressCode:
		m.Subject = "Your code for " + app
		m.Text = lines(
			"Type this code in "+app+" to confirm that this address is yours:",
			l.Secret.Reveal(),
			"It works until "+until+".",
			"If you did not ask for it, do nothing. Somebody may have mistyped their address. Never give the code to anybody.",
		)
	case account.LetterInvitation:
		m.Subject = "Your invitation to " + app
		m.Text = lines(
			"You are invited to "+at+". Open this link to make your account:",
			l.Origin+s.cfg.Pages.Invitation+l.Secret.Reveal(),
			"The link works once, until "+until+".",
			"If you do not know what this is about, do nothing.",
		)
	case account.LetterMore:
		m.Subject = "More changes: " + app
		m.Text = lines(
			"More was changed about your account at "+at+" within the last hour than "+app+" sends mails about.",
			"If that was you, you have nothing to do.",
			"If you do not know about it, sign in"+where+", change your password and end the other sign-ins. The list of what happened stands in your account. If you cannot sign in, ask whoever runs "+app+".",
		)
	case account.LetterChange:
		if l.Change == account.EventPasswordAttacked {
			m.Subject = "Somebody tries passwords on your account: " + app
			m.Text = lines(
				"Somebody has tried ten wrong passwords in a row on your account at "+at+", from browsers that the account does not know.",
				"Look at the sign-ins in your account. If there is one you do not know, change your password and end the other sign-ins. Otherwise nobody got in, and nothing was changed.",
				"From the tenth on each wrong password there makes the next one wait longer, up to 12 hours. If your own right password is refused on a new device, use a browser you have signed in with before, or a passkey, or ask for a new password on the sign-in page, if it offers that. Whoever runs "+app+" can also make a temporary password for you.",
				"If all that was you, you have nothing to do.",
			)
			break
		}
		fallthrough
	default:
		m.Subject = changed(l.Change) + ": " + app
		m.Text = lines(
			"Your account at "+at+": "+strings.ToLower(changed(l.Change)[:1])+changed(l.Change)[1:]+", on "+l.At.Format(when)+by(l)+".",
			"If that is right, you have nothing to do.",
			"If you do not know about it, sign in"+where+", change your password and end the other sign-ins. If you cannot sign in, ask whoever runs "+app+".",
		)
	}
	return m
}

func lines(paragraphs ...string) string { return strings.Join(paragraphs, "\n\n") + "\n" }

func by(l *account.Letter) string {
	switch l.By {
	case account.ByAdmin:
		return ", by an admin"
	case account.ByServer:
		return ", by a command on the server"
	case account.ByKey:
		return ", by one of your API keys"
	case account.BySelf:
	}
	if l.Browser == "" {
		return ""
	}
	return ", from a browser that calls itself " + textsafe.SanitizeSingleLineBounded(l.Browser, maxSaid)
}

// changes says what happened, for each kind of docs/totp.md "Notifications".
var changes = map[account.EventKind]string{
	account.EventPasswordSet:                "A password was set",
	account.EventPasswordChanged:            "The password was changed",
	account.EventPasswordRemoved:            "The password was removed",
	account.EventTOTPAdded:                  "An authenticator app was set up",
	account.EventTOTPReplaced:               "The authenticator app was replaced",
	account.EventTOTPRemoved:                "The authenticator app was removed",
	account.EventPasskeyAdded:               "A passkey was added",
	account.EventPasskeyRemoved:             "A passkey was removed",
	account.EventRecoveryCodeIssued:         "A recovery code was made",
	account.EventRecoveryCodeUsed:           "The recovery code was used",
	account.EventRecoveryCodeReplaced:       "The recovery code was replaced",
	account.EventSecondFactorReset:          "The second factor was removed",
	account.EventTemporaryPasswordSet:       "A temporary password was given out",
	account.EventTemporaryPasswordUsed:      "A temporary password was used",
	account.EventTemporaryPasswordWithdrawn: "A temporary password was taken back",
	account.EventOIDCLinked:                 "The account was linked to the login service",
	account.EventOIDCUnlinked:               "The link to the login service was removed",
	account.EventKeyMinted:                  "An API key was made",
	account.EventKeyRotated:                 "An API key got a new secret",
	account.EventUserSessionsRevoked:        "All sign-ins were ended",
	account.EventSessionRevoked:             "A sign-in was ended",
	account.EventUserDisabled:               "The account was turned off",
	account.EventRightsChanged:              "What the account may do was changed",
	account.EventUserRenamed:                "The address of the account was changed",
	account.EventPasswordLinkUsed:           "A link from a mail gave a new password or passkey",
	account.EventPasswordAttacked:           "Somebody tries passwords on the account",
}

func changed(k account.EventKind) string {
	if s, ok := changes[k]; ok {
		return s
	}
	return "Something about the sign-in was changed"
}
