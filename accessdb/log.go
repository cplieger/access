package accessdb

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sqlitestore"
)

func (t *tx) CreateKeyAttribution(ctx context.Context, a *access.KeyAttribution) error {
	id, _, err := sqlitestore.One(ctx, t, scanInt, "insert into access_attributions(user_id, action, lineage, at) values(?, ?, ?, ?) returning id",
		a.UserID, a.Action, asJSON(a.KeyLineage), ms(a.At))
	if err == nil {
		a.ID = id
	}
	return err
}

func (t *tx) ListKeyAttributions(ctx context.Context) ([]access.KeyAttribution, error) {
	return list(ctx, t, func(r *sql.Rows) (a access.KeyAttribution, err error) {
		err = r.Scan(&a.ID, &a.UserID, &a.Action, listOf{&a.KeyLineage}, timeOf{&a.At})
		return a, err
	}, "select id, user_id, action, lineage, at from access_attributions order by id")
}

func scanFailure(r *sql.Rows) (f account.FailureCount, err error) {
	var revision int64
	err = r.Scan(&f.Name, &f.Method, &f.Trusted, &f.Count, &revision, &f.Locked, &f.Unreported, timeOf{&f.LockedAt})
	f.Revision = uint64(revision) //nolint:gosec // G115: the same 64 bits both ways
	return f, err
}

func (t *tx) AuthFailure(ctx context.Context, ref account.FailureRef) (account.FailureCount, bool, error) {
	return sqlitestore.One(ctx, t, scanFailure, `select name, method, trusted, count, revision, locked, unreported, locked_at
		from access_failures where name = ? and method = ? and trusted = ?`, ref.Name, ref.Method, ref.Trusted)
}

func (t *tx) PutAuthFailure(ctx context.Context, f account.FailureCount) error {
	_, err := t.write(ctx, `insert into access_failures(name, method, trusted, count, revision, locked, unreported, locked_at)
		values(?, ?, ?, ?, ?, ?, ?, ?) on conflict do update set count = excluded.count, revision = excluded.revision,
		locked = excluded.locked, unreported = excluded.unreported, locked_at = excluded.locked_at`,
		f.Name, f.Method, f.Trusted, f.Count, int64(f.Revision), f.Locked, f.Unreported, ms(f.LockedAt)) //nolint:gosec // G115: the same 64 bits both ways
	return err
}

func (t *tx) UnreportedLocks(ctx context.Context) ([]account.FailureCount, error) {
	return list(ctx, t, scanFailure, `select name, method, trusted, count, revision, locked, unreported, locked_at
		from access_failures where unreported order by name, method, trusted`)
}

func (t *tx) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	_, err := t.write(ctx, "delete from access_failures where name = ? and method = ? and trusted = ?", ref.Name, ref.Method, ref.Trusted)
	return err
}

func (t *tx) DeleteAuthFailures(ctx context.Context, name string, methods []access.Method) error {
	_, err := t.write(ctx, "delete from access_failures where name = ? and method in (select value from json_each(?))", name, asJSON(methods))
	return err
}

func (t *tx) PruneAuthFailures(ctx context.Context, keep []string) (int64, error) {
	if keep == nil {
		keep = []string{} // json_each gives one row for null
	}
	return t.write(ctx, "delete from access_failures where name not in (select value from json_each(?))", asJSON(keep))
}

const logColumns = `seq, class, at, ip, actor_label, actor_user_agent, actor_key_suffix, detail, kind, event_at, method, added, removed,
	session_ids, actor_user, actor_session, actor_key, actor_out_of_band, user_id, key_id, passkey_id, sso_mode, previous_sso_mode, trusted`

func scanLog(r *sql.Rows) (e account.LogEntry, err error) {
	var ip string
	v := &e.Event
	err = r.Scan(&v.Seq, &e.Class, timeOf{&e.At}, &ip, &e.ActorLabel, &e.ActorUserAgent, &e.ActorKeySuffix, &e.Detail, &v.Kind,
		timeOf{&v.At}, &v.Method, listOf{&v.Added}, listOf{&v.Removed}, listOf{&v.SessionIDs}, &v.Actor.UserID, &v.Actor.SessionID, &v.Actor.KeyID, &v.Actor.OutOfBand,
		&v.UserID, &v.KeyID, &v.PasskeyID, &v.SSOMode, &v.PreviousSSOMode, &v.Trusted)
	if err != nil {
		return e, err
	}
	if ip != "" {
		e.IP, err = netip.ParseAddr(ip)
	}
	return e, err
}

func (t *tx) AppendLog(ctx context.Context, e *account.LogEntry) error {
	if !slices.Contains(account.LogClasses(), e.Class) {
		return errors.New("accessdb: no such class of log entries")
	}
	if _, err := t.write(ctx, "insert into access_log_classes(class, evicted) values(?, 0) on conflict do nothing", e.Class); err != nil {
		return err
	}
	var ip string
	if e.IP.IsValid() {
		ip = e.IP.String()
	}
	v := &e.Event
	seq, found, err := sqlitestore.One(ctx, t, scanInt, "update access_log_head set seq = seq + 1 returning seq")
	if err == nil && !found {
		err = errNoHead
	}
	if err != nil {
		return err
	}
	_, err = t.write(ctx, `insert into access_log(seq, class, at, ip, actor_label, actor_user_agent, actor_key_suffix,
		detail, kind, event_at, method, added, removed, session_ids, actor_user, actor_session, actor_key, actor_out_of_band, user_id, key_id,
		passkey_id, sso_mode, previous_sso_mode, trusted)
		values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		seq, e.Class, ms(e.At), ip, e.ActorLabel, e.ActorUserAgent, e.ActorKeySuffix, e.Detail, v.Kind, ms(v.At), v.Method, asJSON(v.Added), asJSON(v.Removed),
		asJSON(v.SessionIDs), v.Actor.UserID, v.Actor.SessionID, v.Actor.KeyID, v.Actor.OutOfBand, v.UserID, v.KeyID, v.PasskeyID,
		int64(v.SSOMode), int64(v.PreviousSSOMode), v.Trusted)
	if err == nil {
		v.Seq = uint64(seq) //nolint:gosec // G115: SQLite counts from 1
	}
	return err
}

func (t *tx) ListLog(ctx context.Context, r account.LogRange) ([]account.LogEntry, error) {
	if r.Limit < 1 {
		return nil, errLimit
	}
	after, before := bounded(r.AfterSeq), bounded(r.BeforeSeq)
	if before == 0 {
		before = 1<<63 - 1
	}
	if r.Descending {
		return list(ctx, t, scanLog, "select "+logColumns+" from access_log where seq > ? and seq < ? order by seq desc limit ?", after, before, r.Limit)
	}
	return list(ctx, t, scanLog, "select "+logColumns+" from access_log where seq > ? and seq < ? order by seq limit ?", after, before, r.Limit)
}

// bounded is n as SQLite holds it. A larger one is beyond every entry.
func bounded(n uint64) int64 { return int64(min(n, 1<<63-1)) } //nolint:gosec // G115: bounded here

func (t *tx) PruneLog(ctx context.Context, p account.LogPrune) (int, error) {
	switch {
	case p.Limit < 1:
		return 0, errLimit
	case p.Keep < 0, (p.Keep > 0) == !p.Before.IsZero():
		return 0, errors.New("accessdb: a prune has a number to keep or a time, not both")
	case p.Keep == 0:
		n, err := t.write(ctx, `delete from access_log where seq in (select seq from access_log
			where class = ? and (at is null or at < ?) order by seq limit ?)`, p.Class, ceil(p.Before), p.Limit)
		return int(n), err
	}
	n, err := t.write(ctx, `delete from access_log where seq in (select seq from access_log where class = ?1 and seq <=
		(select seq from access_log where class = ?1 order by seq desc limit 1 offset ?2) order by seq limit ?3)`, p.Class, p.Keep, p.Limit)
	if err != nil {
		return 0, err
	}
	_, err = t.write(ctx, "update access_log_classes set evicted = evicted + ? where class = ?", n, p.Class)
	return int(n), err
}

func (t *tx) LogStats(ctx context.Context) ([]account.LogClassStats, error) {
	stats, err := list(ctx, t, func(r *sql.Rows) (s account.LogClassStats, err error) {
		err = r.Scan(&s.Class, &s.Count, &s.Evicted)
		return s, err
	}, `select class, (select count(*) from access_log l where l.class = c.class), evicted from access_log_classes c`)
	order := account.LogClasses()
	slices.SortFunc(stats, func(a, b account.LogClassStats) int {
		return slices.Index(order, a.Class) - slices.Index(order, b.Class)
	})
	return stats, err
}

func (t *tx) LogHead(ctx context.Context) (account.LogHead, error) {
	h, found, err := sqlitestore.One(ctx, t, func(r *sql.Rows) (h account.LogHead, err error) {
		err = r.Scan(&h.Epoch, &h.History, &h.Seq)
		return h, err
	}, "select epoch, history, seq from access_log_head")
	if err == nil && !found {
		err = errNoHead
	}
	return h, err
}

var errNoHead = errors.New("accessdb: the row that counts the log is missing")
