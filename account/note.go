package account

import (
	"cmp"
	"context"
	"log/slog"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
)

// notesAnHour is how many notes one person gets, and one more that says so.
const notesAnHour = 10

// noted are the kinds a person gets a note about, whichever says most first: one act
// writes several entries, and one mail tells of it.
var noted = []EventKind{
	EventUserRenamed, EventUserDisabled, EventPasswordLinkUsed, EventSecondFactorReset,
	EventTemporaryPasswordSet, EventTemporaryPasswordUsed, EventRecoveryCodeUsed,
	EventPasswordSet, EventPasswordChanged, EventPasswordRemoved,
	EventTOTPAdded, EventTOTPReplaced, EventTOTPRemoved, EventPasskeyAdded, EventPasskeyRemoved,
	EventOIDCLinked, EventOIDCUnlinked, EventRecoveryCodeIssued, EventRecoveryCodeReplaced,
	EventKeyMinted, EventKeyRotated, EventTemporaryPasswordWithdrawn,
	EventRightsChanged, EventUserSessionsRevoked, EventSessionRevoked, EventPasswordAttacked,
}

// notedByOthers are those that are news only when somebody else did it.
var notedByOthers = []EventKind{EventUserDisabled, EventRightsChanged, EventUserSessionsRevoked, EventSessionRevoked}

// NotedKinds are the kinds of a LetterChange, for the words of a Mailer.
func NotedKinds() []EventKind { return slices.Clone(noted) }

// note is a letter to the person whose ID is userID, about the entries of one change.
type note struct {
	letter Letter
	userID int64
}

// notesIn answers the notes of the run's entries, each to the address its person had
// confirmed before the change.
func (j *journal) notesIn(ctx context.Context, tx Tx) ([]note, error) {
	if j.s.mailer == nil {
		return nil, nil
	}
	var out []note
	for id, e := range mostTelling(j.entries) {
		to, err := j.confirmed(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		if to == "" {
			continue
		}
		a := activityOf(e, id)
		out = append(out, note{userID: id, letter: Letter{Kind: LetterChange, To: to, At: e.At, Change: e.Event.Kind, By: a.By, Browser: a.ActorUserAgent}})
		if a.By == "" {
			out[len(out)-1].letter.Browser = j.ua
		}
	}
	slices.SortFunc(out, func(a, b note) int { return cmp.Compare(a.userID, b.userID) })
	return out, nil
}

// mostTelling is, for each user, the one of entries that a note tells of.
func mostTelling(entries []LogEntry) map[int64]*LogEntry {
	best := map[int64]*LogEntry{}
	for i := range entries {
		e := &entries[i]
		id := e.Event.UserID
		if now := best[id]; noteOf(e) && (now == nil || slices.Index(noted, e.Event.Kind) < slices.Index(noted, now.Event.Kind)) {
			best[id] = e
		}
	}
	for i := range entries {
		if entries[i].Event.Kind == EventUserCreated { // whoever makes an account knows it
			delete(best, entries[i].Event.UserID)
		}
	}
	return best
}

// noteOf reports whether its person hears of e.
func noteOf(e *LogEntry) bool {
	k := e.Event.Kind
	if e.Event.UserID == 0 || !slices.Contains(noted, k) {
		return false
	}
	by := activityOf(e, e.Event.UserID).By
	return by == ByAdmin || by == ByServer || !slices.Contains(notedByOthers, k)
}

// confirmed is the address the user whose ID is userID had confirmed before the run's
// change, empty for none.
func (j *journal) confirmed(ctx context.Context, tx Tx, userID int64) (string, error) {
	if former, renamed := j.former[userID]; renamed {
		return former, nil
	}
	u, found, err := tx.UserByID(ctx, userID)
	if err != nil || !found || u.ConfirmedAt.IsZero() {
		return "", err
	}
	return u.Username, nil
}

// renames keeps the address u has, which the run is about to change, for its note.
func (j *journal) renames(u *access.User) {
	j.former[u.ID] = ""
	if !u.ConfirmedAt.IsZero() {
		j.former[u.ID] = u.Username
	}
}

// sendNotes hands over the notes of a change that is stored, while mail is on. The log
// says what becomes of them, here or in the Mailer.
func (s *Service) sendNotes(notes []note) {
	if len(notes) == 0 {
		return
	}
	r, err := s.loadRules()
	if err != nil || !r.Mail {
		return
	}
	now := s.now()
	for i := range notes {
		id, l := notes[i].userID, &notes[i].letter
		send, err := s.holdMail(l.Kind)
		if err != nil {
			s.sometimes(context.Background(), slog.LevelWarn, "access.mail.note_refused", "user_id", id, "kind", l.Change, "error_type", errclass.Of(err))
			continue
		}
		if s.notes.take(id, now).After(now) {
			send(nil)
			continue
		}
		if s.notes.next(id, now).After(now) { // that was the last one
			l.Kind, l.Change, l.By, l.Browser = LetterMore, "", "", ""
		}
		l.Origin = r.HTTPSOrigin
		send(l)
	}
}
