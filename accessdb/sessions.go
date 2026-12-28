package accessdb

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
)

const sessionColumns = `hash, id, user_id, method, multi_factor, trusted_device, user_agent, label, last_ip, created_at, last_activity,
	auth_time, step_up_time, idle_cap, absolute_cap, renewed_at, previous_hash, previous_until, renewed_from`

func scanSession(r *sql.Rows) (s access.Session, err error) {
	err = r.Scan(hashOf{&s.TokenHash}, &s.ID, &s.UserID, &s.AuthMethod, &s.MultiFactor, &s.TrustedDevice, &s.UserAgent, &s.Label, &s.LastIP,
		timeOf{&s.CreatedAt}, timeOf{&s.LastActivity}, timeOf{&s.AuthTime}, timeOf{&s.StepUpTime}, &s.IdleCap, &s.AbsoluteCap,
		timeOf{&s.RenewedAt}, hashOf{&s.PreviousHash}, timeOf{&s.PreviousUntil}, hashOf{&s.RenewedFrom})
	return s, err
}

func sessionValues(s *access.Session) []any {
	return []any{
		hash(s.TokenHash), s.ID, s.UserID, s.AuthMethod, s.MultiFactor, s.TrustedDevice, s.UserAgent, s.Label, s.LastIP,
		ms(s.CreatedAt), ms(s.LastActivity), ms(s.AuthTime), ms(s.StepUpTime), int64(s.IdleCap), int64(s.AbsoluteCap),
		ms(s.RenewedAt), hash(s.PreviousHash), ms(s.PreviousUntil), hash(s.RenewedFrom),
	}
}

func (t *tx) CreateSession(ctx context.Context, s *access.Session) error {
	if s.TokenHash.IsZero() || s.ID == "" {
		return errEmpty
	}
	if taken, err := t.hashesTaken(ctx, s); err != nil || taken {
		return cmp.Or(err, errTaken)
	}
	n, err := t.write(ctx, `insert into access_sessions(`+sessionColumns+`)
		values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict do nothing`, sessionValues(s)...)
	if err == nil && n == 0 {
		err = errTaken
	}
	return err
}

func (t *tx) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	s, found, err := sqlitestore.One(ctx, t, scanSession, "select "+sessionColumns+" from access_sessions where hash = ?1 or previous_hash = ?1", hash(h))
	if !found {
		return nil, false, err
	}
	return &s, true, nil
}

func (t *tx) SessionByID(ctx context.Context, ref access.SessionRef) (*access.Session, bool, error) {
	s, found, err := sqlitestore.One(ctx, t, scanSession, "select "+sessionColumns+" from access_sessions where id = ? and user_id = ?", ref.ID, ref.UserID)
	if !found {
		return nil, false, err
	}
	return &s, true, nil
}

func (t *tx) SettleSession(ctx context.Context, ref access.SessionRef, h access.Hash, until time.Time) error {
	_, err := t.write(ctx, `update access_sessions set previous_until = ?
		where id = ? and user_id = ? and hash = ? and previous_hash is not null and previous_until is null`, ms(until), ref.ID, ref.UserID, hash(h))
	return err
}

// hashesTaken reports whether another session is found under a hash of s.
func (t *tx) hashesTaken(ctx context.Context, s *access.Session) (bool, error) {
	if s.TokenHash.Equal(s.PreviousHash) {
		return true, nil
	}
	return t.exists(ctx, `select 1 from access_sessions
		where id <> ?1 and (hash in (?2, ?3) or previous_hash in (?2, ?3))`, s.ID, hash(s.TokenHash), hash(s.PreviousHash))
}

func (t *tx) SessionsByUserID(ctx context.Context, userID int64) ([]access.Session, error) {
	return list(ctx, t, scanSession, "select "+sessionColumns+" from access_sessions where user_id = ? order by id", userID)
}

func (t *tx) UpdateSessionActivity(ctx context.Context, h access.Hash, act access.SessionActivity) error {
	_, err := t.write(ctx, `update access_sessions set last_activity = ?1, last_ip = ?2
		where hash = ?3 and ?1 is not null and (last_activity is null or last_activity < ?1)`, ms(act.At), act.IP, hash(h))
	return err
}

func (t *tx) RotateSession(ctx context.Context, rot account.Rotation) error {
	cur, found, err := sqlitestore.One(ctx, t, scanSession, "select "+sessionColumns+" from access_sessions where id = ? and user_id = ?", rot.ID, rot.UserID)
	next := rot.Next
	switch {
	case err != nil:
		return err
	case !found, !rot.ExpectHash.IsZero() && !rot.ExpectHash.Equal(cur.TokenHash):
		return account.ErrNotFound
	case next.ID != rot.ID, next.UserID != rot.UserID:
		return errors.New("accessdb: a rotation keeps the session's id and user")
	case next.TokenHash.IsZero():
		return errEmpty
	}
	taken, err := t.hashesTaken(ctx, &next)
	if err != nil {
		return err
	}
	if taken {
		return errTaken
	}
	if cur.LastActivity.After(next.LastActivity) {
		next.LastActivity, next.LastIP = cur.LastActivity, cur.LastIP
	}
	return t.writeOne(ctx, `update access_sessions set (`+sessionColumns+`) = (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		where id = ?`, append(sessionValues(&next), next.ID)...)
}

func (t *tx) UpdateSessionLabel(ctx context.Context, ref access.SessionRef, label string) error {
	return t.writeOne(ctx, "update access_sessions set label = ? where id = ? and user_id = ?", label, ref.ID, ref.UserID)
}

func (t *tx) DeleteSession(ctx context.Context, ref access.SessionRef) error {
	return t.writeOne(ctx, "delete from access_sessions where id = ? and user_id = ?", ref.ID, ref.UserID)
}

func (t *tx) DeleteSessionByHash(ctx context.Context, h access.Hash) error {
	_, err := t.write(ctx, "delete from access_sessions where hash = ?", hash(h))
	return err
}

func (t *tx) DeleteUserSessions(ctx context.Context, userID int64, exceptID string) ([]string, error) {
	return list(ctx, t, scanText, "delete from access_sessions where user_id = ? and id <> ? returning id", userID, exceptID)
}

// CleanupExpiredSessions deletes at most limit sessions that
// access.ValidateSession refuses at now, and returns them.
func (s *Store) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	if limit < 1 || timeouts.Idle <= 0 || timeouts.TrustedIdle <= 0 {
		return nil, errors.New("accessdb: a limit and both timeouts are more than 0")
	}
	var gone []access.SessionRef
	err := s.save(ctx, func(t *tx) error {
		gone = nil
		all, err := sqlitestore.All(ctx, t, scanSession, "select "+sessionColumns+" from access_sessions")
		if err != nil {
			return err
		}
		var ids []string
		for i := range all {
			if len(ids) < limit && access.ValidateSession(&all[i], timeouts, now) != nil {
				gone = append(gone, access.SessionRef{ID: all[i].ID, UserID: all[i].UserID})
				ids = append(ids, all[i].ID)
			}
		}
		_, err = t.write(ctx, "delete from access_sessions where id in (select value from json_each(?))", asJSON(ids))
		return err
	})
	if err != nil {
		return nil, err
	}
	return gone, nil
}
