package account

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// maxBrowsers is how many browsers one user has (makeRoomIn).
const maxBrowsers = 50

// maxSharing is how many people one browser's cookie has a token for.
const maxSharing = 4

// browserTokenBytes is the size of a random token in a browser's cookie, in
// which it stands as hex.
const browserTokenBytes = 32

func newBrowserToken() masked.Secret {
	b := make([]byte, browserTokenBytes)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+); it crashes the program instead
	return masked.NewSecret(hex.EncodeToString(b))
}

func browserHash(token masked.Secret) access.Hash {
	return access.NewHash(access.HexSHA256("browser:" + token.Reveal()))
}

// tokensOf are the tokens in c's cookie, one for each person who has completed a
// sign-in there, the last one first. A value rememberIn could not have made has
// none, and so costs no read.
func tokensOf(c Client) []masked.Secret {
	var tokens []masked.Secret
	for t := range strings.SplitSeq(c.Device.Reveal(), ".") {
		if len(tokens) == maxSharing || len(t) != 2*browserTokenBytes || strings.Trim(t, "0123456789abcdef") != "" {
			return nil
		}
		tokens = append(tokens, masked.NewSecret(t))
	}
	return tokens
}

// browserByToken is the known browser tx holds token for; a store answering one
// of another hash has found none (rule 4).
func (s *Service) browserByToken(ctx context.Context, tx Tx, token masked.Secret) (access.Browser, bool, error) {
	hash := browserHash(token)
	b, found, err := tx.BrowserByHash(ctx, hash)
	if err != nil || !found || !b.TokenHash.Equal(hash) || !b.Known(s.now()) {
		return access.Browser{}, false, err
	}
	return b, true, nil
}

// knownIn is the browser c comes from, as tx holds it, when the user whose ID
// is userID has it; false for a new one.
func (s *Service) knownIn(ctx context.Context, tx Tx, c Client, userID int64) (access.Browser, bool, error) {
	for _, token := range tokensOf(c) {
		b, known, err := s.browserByToken(ctx, tx, token)
		if err != nil {
			return access.Browser{}, false, err
		}
		if known && b.UserID == userID {
			return b, true, nil
		}
	}
	return access.Browser{}, false, nil
}

// knownTo is knownIn's browser ID in a View of its own, for an attempt to name;
// empty for a new browser.
func (s *Service) knownTo(ctx context.Context, c Client, userID int64) (string, error) {
	if len(tokensOf(c)) == 0 {
		return "", nil
	}
	return read(ctx, s, func(tx Tx) (string, error) {
		b, _, err := s.knownIn(ctx, tx, c, userID)
		return b.ID, err
	})
}

// anyKnownIn reports whether the user whose ID is userID has a known browser,
// and enrols whether one of them may bind their first second factor (enrols).
func (s *Service) anyKnownIn(ctx context.Context, tx Tx, u *access.User) (known, enrolling bool, err error) {
	list, err := tx.BrowsersByUserID(ctx, u.ID)
	for i := range list {
		if list[i].Known(s.now()) {
			known, enrolling = true, enrolling || enrols(&list[i], u)
		}
	}
	return known, enrolling, err
}

// enrols reports whether b, a known browser of u, may bind u's first second
// factor: u signed in on it since their RecoveryGeneration last rose, so a
// reset for a lost phone, a new password or a changed role makes every browser
// known before it a new one for this. Its tries stay counted on it.
func enrols(b *access.Browser, u *access.User) bool { return b.Generation == u.RecoveryGeneration }

// enrolsIn is enrols for the browser an attempt named, as tx holds it.
func (s *Service) enrolsIn(ctx context.Context, tx Tx, id string, u *access.User) (bool, error) {
	if id == "" {
		return false, nil
	}
	b, found, err := tx.BrowserByID(ctx, access.BrowserRef{ID: id, UserID: u.ID})
	return found && b.Known(s.now()) && enrols(&b, u), err
}

// remembered is what a completed sign-in gives its browser: the row's ID, which
// the session keeps, whether the account did not know it before, and its cookie.
type remembered struct {
	id     string
	cookie masked.Secret
	first  bool
}

// rememberIn makes c's browser one that u's account knows, inside the write
// that completes a sign-in or a step-up there, or sets a new credential in place of a
// temporary password. A known one keeps its row, gets
// another token, so a copy of its cookie ends here, and has no failed try any
// more. The cookie keeps the tokens of the others who signed in there, so a
// computer that people share knows each of them. It never runs after that write:
// a token given for a write that failed would be one nobody proved anything for.
func (s *Service) rememberIn(ctx context.Context, tx Tx, c Client, u *access.User) (remembered, error) {
	var b access.Browser
	token, known := newBrowserToken(), false
	cookie := []string{token.Reveal()}
	for _, t := range tokensOf(c) {
		row, live, err := s.browserByToken(ctx, tx, t)
		switch {
		case err != nil:
			return remembered{}, err
		case live && row.UserID == u.ID:
			b, known = row, true
		case live && len(cookie) < maxSharing:
			cookie = append(cookie, t.Reveal())
		}
	}
	now := s.stamp()
	if !known {
		b = access.Browser{ID: newID(), UserID: u.ID, FirstUsed: now}
	}
	b.TokenHash, b.UserAgent, b.LastIP = browserHash(token), sanitizeUserAgent(c.UserAgent), ipText(c)
	b.LastUsed, b.Generation, b.Failures = now, u.RecoveryGeneration, 0
	out := remembered{id: b.ID, cookie: masked.NewSecret(strings.Join(cookie, ".")), first: !known}
	if known {
		return out, tx.UpdateBrowser(ctx, b)
	}
	if err := makeRoomIn(ctx, tx, u.ID); err != nil {
		return remembered{}, err
	}
	return out, tx.CreateBrowser(ctx, b)
}

// on names b in the run's entries that say how the user whose ID is userID set a new
// credential there: the sign-in that follows finds a browser that is known already.
func (j *journal) on(userID int64, b remembered) {
	for i := range j.entries {
		e := &j.entries[i].Event
		if e.UserID == userID && (e.Kind == EventPasswordSet || e.Kind == EventPasskeyAdded) {
			e.BrowserID, e.NewBrowser = b.id, b.first
		}
	}
}

// makeRoomIn deletes browsers of userID until one more fits: first those with a
// single sign-in, which a private window or a script leaves behind each time,
// then the others, each time the one not used for longest.
func makeRoomIn(ctx context.Context, tx Tx, userID int64) error {
	list, err := tx.BrowsersByUserID(ctx, userID)
	if err != nil {
		return err
	}
	slices.SortFunc(list, func(a, b access.Browser) int {
		return cmp.Or(cmp.Compare(usedAgain(&a), usedAgain(&b)), a.LastUsed.Compare(b.LastUsed), strings.Compare(a.ID, b.ID))
	})
	for i := 0; len(list)-i >= maxBrowsers; i++ {
		if err := tx.DeleteBrowser(ctx, access.BrowserRef{ID: list[i].ID, UserID: userID}); err != nil {
			return err
		}
	}
	return nil
}

// usedAgain is 1 for a browser with more than its first sign-in, else 0.
func usedAgain(b *access.Browser) int {
	if b.LastUsed.After(b.FirstUsed) {
		return 1
	}
	return 0
}

// newID is a fresh 128-bit hex ID.
func newID() string {
	id := make([]byte, 16)
	_, _ = rand.Read(id) // crypto/rand.Read never fails (Go 1.24+); it crashes the program instead
	return hex.EncodeToString(id)
}

// tally is where the tries of a counted check add up: on the known browser it
// comes from, or for a new one on the record of the name and method, which
// all new browsers share.
type tally struct {
	ref     FailureRef
	browser access.BrowserRef
	// began is whether this try's own count put Unreported on the record: a tenth one,
	// which was no attack should it be right.
	began bool
}

// tallyOf is m's tally for res's attempt on the user whose ID is userID, or for
// userID 0 on canonical, a name nobody has.
func (s *Service) tallyOf(res *ratelimit.Reservation, userID int64, canonical string, m access.Method) tally {
	return tally{
		ref:     FailureRef{Name: failureName(s.failureMAC(), userID, canonical), Method: m},
		browser: access.BrowserRef{ID: res.Binding().Browser(), UserID: userID},
	}
}

func (t *tally) known() bool { return t.browser.ID != "" }

// tryIn counts one try on t's known browser inside tx, before its secret is
// compared. False, counting nothing, says that another try has just ended the
// browser: this one is then no better than a new browser's, and the next one is
// counted as such. A sign-in completed meanwhile, which gave the browser another
// token, ends no try under way: a second click on "Sign in" is one.
func (s *Service) tryIn(ctx context.Context, tx Tx, t *tally) (bool, error) {
	b, found, err := tx.BrowserByID(ctx, t.browser)
	if err != nil || !found || !b.Known(s.now()) {
		return false, err
	}
	b.Failures++
	return true, tx.UpdateBrowser(ctx, b)
}

// takeBackIn takes back the one try tryIn counted, whose secret was right. The
// tries before it stay until the sign-in is complete (rememberIn): a right
// password followed by a wrong code is still a failed try.
func takeBackIn(ctx context.Context, tx Tx, t *tally) error {
	b, found, err := tx.BrowserByID(ctx, t.browser)
	if err != nil || !found || b.Failures == 0 {
		return err
	}
	b.Failures--
	return tx.UpdateBrowser(ctx, b)
}

// sweepBrowsers deletes the browsers that are known no more at now, at most
// MaxSweepBatch in one write, again while a write deleted a full batch and ctx
// is live. One that ended by failed tries is journalled. It returns how many
// it deleted.
func (s *Service) sweepBrowsers(ctx context.Context, now time.Time) int {
	deleted := 0
	for {
		n := 0
		err := s.changeFrom(ctx, source{}, func(tx Tx, j *journal) (err error) {
			n, err = s.sweepBrowsersIn(ctx, tx, j, now)
			return err
		})
		if err != nil {
			s.logger().Warn("access.sweep.browsers_failed", "error_type", errclass.Of(err), "detail", "the next pass tries again")
			return deleted
		}
		deleted += n
		if n < MaxSweepBatch || ctx.Err() != nil {
			return deleted
		}
	}
}

func (s *Service) sweepBrowsersIn(ctx context.Context, tx Tx, j *journal, now time.Time) (int, error) {
	ended, err := tx.EndedBrowsers(ctx, now, MaxSweepBatch)
	if err != nil {
		return 0, err
	}
	for i := range ended {
		if err := tx.DeleteBrowser(ctx, access.BrowserRef{ID: ended[i].ID, UserID: ended[i].UserID}); err != nil {
			return 0, err
		}
		if ended[i].Failures >= access.BrowserFailures {
			j.addDetail(Event{Kind: EventBrowserForgotten, At: s.now(), UserID: ended[i].UserID, BrowserID: ended[i].ID}, LogDetailBrowserFailures)
		}
	}
	return len(ended), nil
}
