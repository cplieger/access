package accesstest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// userRecords: rule 24, the per-user records.
func (c *contract) userRecords(t *testing.T) {
	t.Run("totp", func(t *testing.T) { perUserCases(t, c, totpKind) })
	t.Run("recovery_code", func(t *testing.T) { perUserCases(t, c, recoveryKind) })
	t.Run("temporary_password", func(t *testing.T) { perUserCases(t, c, temporaryKind) })
	t.Run("provider_check", func(t *testing.T) { perUserCases(t, c, checkKind) })
	t.Run("silent_checks", c.silentChecks)
	t.Run("list_totp", c.listTOTP)
}

func perUserCases[T any](t *testing.T, c *contract, k perUser[T]) {
	t.Run("one_per_user", func(t *testing.T) { checkPerUser(t, c.store(t), k) })
	t.Run("rolls_back", func(t *testing.T) { perUserRollsBack(t, c.store(t), k) })
}

// perUser is one record type a user holds at most one of.
type perUser[T any] struct {
	version func(userID int64, n int) T // a distinct record of userID for each n
	get     func(ctx context.Context, tx account.Tx, userID int64) (T, bool, error)
	set     func(ctx context.Context, tx account.Tx, rec T) error
	del     func(ctx context.Context, tx account.Tx, userID int64) error
}

var totpKind = perUser[access.TOTP]{
	version: newTOTP,
	get: func(ctx context.Context, tx account.Tx, id int64) (access.TOTP, bool, error) {
		return tx.TOTPByUserID(ctx, id)
	},
	set: func(ctx context.Context, tx account.Tx, r access.TOTP) error { return tx.SetTOTP(ctx, r) },
	del: func(ctx context.Context, tx account.Tx, id int64) error { return tx.DeleteTOTP(ctx, id) },
}

var recoveryKind = perUser[access.RecoveryCode]{
	version: newRecoveryCode,
	get: func(ctx context.Context, tx account.Tx, id int64) (access.RecoveryCode, bool, error) {
		return tx.RecoveryCodeByUserID(ctx, id)
	},
	set: func(ctx context.Context, tx account.Tx, r access.RecoveryCode) error {
		return tx.SetRecoveryCode(ctx, r)
	},
	del: func(ctx context.Context, tx account.Tx, id int64) error { return tx.DeleteRecoveryCode(ctx, id) },
}

var temporaryKind = perUser[access.TemporaryPassword]{
	version: newTemporaryPassword,
	get: func(ctx context.Context, tx account.Tx, id int64) (access.TemporaryPassword, bool, error) {
		return tx.TemporaryPasswordByUserID(ctx, id)
	},
	set: func(ctx context.Context, tx account.Tx, r access.TemporaryPassword) error {
		return tx.SetTemporaryPassword(ctx, r)
	},
	del: func(ctx context.Context, tx account.Tx, id int64) error { return tx.DeleteTemporaryPassword(ctx, id) },
}

var checkKind = perUser[account.ProviderCheck]{
	version: newProviderCheck,
	get: func(ctx context.Context, tx account.Tx, id int64) (account.ProviderCheck, bool, error) {
		return tx.ProviderCheckByUserID(ctx, id)
	},
	set: func(ctx context.Context, tx account.Tx, r account.ProviderCheck) error {
		return tx.SetProviderCheck(ctx, r)
	},
	del: func(ctx context.Context, tx account.Tx, id int64) error { return tx.DeleteProviderCheck(ctx, id) },
}

func newProviderCheck(userID int64, n int) account.ProviderCheck {
	at := epoch.Add(time.Duration(n) * time.Minute)
	return account.ProviderCheck{
		Key: fresh("sealed"), KeyFrom: at, SignedInAt: at.Add(time.Second), GoodAt: at.Add(time.Minute), AskedAt: at.Add(time.Hour),
		UserID: userID, Sent: n%2 == 1, Tried: n%2 == 0,
	}
}

// silentChecks: only the records with a key whose SilentSince is set and not after
// the time asked for count, and the earliest of them is answered.
func (c *contract) silentChecks(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	for i, silent := range []time.Time{{}, epoch.Add(2 * time.Hour), epoch.Add(time.Hour), epoch.Add(3 * time.Hour), epoch.Add(time.Minute)} {
		rec := newProviderCheck(mustUser(t, s, fmt.Sprint("person", i)).ID, i)
		rec.SilentSince = silent
		if i == 4 {
			rec.Key = ""
		}
		check(t, "SetProviderCheck", s.SetProviderCheck(ctx, rec))
	}
	for _, tc := range []struct {
		before, since time.Time
		people        int
	}{{before: epoch}, {before: epoch.Add(time.Hour), since: epoch.Add(time.Hour), people: 1}, {before: epoch.Add(150 * time.Minute), since: epoch.Add(time.Hour), people: 2}, {before: epoch.Add(4 * time.Hour), since: epoch.Add(time.Hour), people: 3}} {
		people, since, err := s.SilentProviderChecks(ctx, tc.before)
		if err != nil || people != tc.people || !since.Equal(tc.since) {
			t.Errorf("SilentProviderChecks(%v) = %d, %v, %v; want %d, %v", tc.before, people, since, err, tc.people, tc.since)
		}
	}
}

func newTOTP(userID int64, n int) access.TOTP {
	return access.TOTP{CreatedAt: epoch.Add(time.Duration(n) * time.Minute), Sealed: fresh("sealed"), UserID: userID, LastStep: int64(60_000_000 + n)}
}

func newRecoveryCode(userID int64, n int) access.RecoveryCode {
	return access.RecoveryCode{CreatedAt: epoch.Add(time.Duration(n) * time.Minute), Hash: access.NewHash(fresh("recovery")), UserID: userID}
}

func newTemporaryPassword(userID int64, n int) access.TemporaryPassword {
	at := epoch.Add(time.Duration(n) * time.Minute)
	return access.TemporaryPassword{
		CreatedAt: at, ExpiresAt: at.Add(24 * time.Hour), Hash: access.NewHash(fresh("temporary")),
		UserID: userID, GivenBy: int64(n), GivenUnder: uint64(n), Dormant: n%2 == 1, //nolint:gosec // G115: a small case number
	}
}

// expectRecord fails t unless userID's record on s reads as want, or as
// nothing when want is nil.
func expectRecord[T any](t *testing.T, s account.Tx, k perUser[T], when string, userID int64, want *T) {
	t.Helper()
	got, found, err := k.get(t.Context(), s, userID)
	switch {
	case err != nil:
		t.Errorf("%s: read = %v", when, err)
	case want == nil && (found || !reflect.ValueOf(got).IsZero()):
		t.Errorf("%s: read = (found %t, zero %t), want nothing", when, found, reflect.ValueOf(got).IsZero())
	case want != nil && !found:
		t.Errorf("%s: read found nothing, want the record", when)
	case want != nil:
		if path := firstDiff(reflect.ValueOf(*want), reflect.ValueOf(got), reflect.TypeFor[T]().Name()); path != "" {
			t.Errorf("%s: %s does not read back as written", when, path)
		}
	}
}

// checkPerUser: one record per user, written whole over the last, read by
// its user alone, and deleted idempotently.
func checkPerUser[T any](t *testing.T, s DirectStore, k perUser[T]) {
	ctx := t.Context()
	set := func(rec T) error { return k.set(ctx, s, rec) }
	del := func(id int64) error { return k.del(ctx, s, id) }
	u, other := mustUser(t, s, "holder"), mustUser(t, s, "bystander")
	kept := k.version(other.ID, 9)
	check(t, "set the bystander's record", set(kept))
	expectRecord(t, s, k, "before any write", u.ID, nil)
	first, second := k.version(u.ID, 1), k.version(u.ID, 2)
	check(t, "first set", set(first))
	expectRecord(t, s, k, "after the first set", u.ID, &first)
	check(t, "second set", set(second))
	expectRecord(t, s, k, "after a second set over the first", u.ID, &second)
	expectRecord(t, s, k, "the bystander after the holder's writes", other.ID, &kept)
	check(t, "delete", del(u.ID))
	expectRecord(t, s, k, "after delete", u.ID, nil)
	expectRecord(t, s, k, "the bystander after the holder's delete", other.ID, &kept)
	if err := del(u.ID); err != nil {
		t.Errorf("a second delete = %v, want nil", err)
	}
	if err := del(4242); err != nil {
		t.Errorf("delete for a user with no record = %v, want nil", err)
	}
}

// perUserRollsBack: a set or a delete inside an Update that returns an
// error leaves the record as it was.
func perUserRollsBack[T any](t *testing.T, s DirectStore, k perUser[T]) {
	ctx := t.Context()
	u := mustUser(t, s, "holder")
	first := k.version(u.ID, 1)
	check(t, "set", k.set(ctx, s, first))
	for _, w := range []struct {
		write func(account.Tx) error
		name  string
	}{
		{func(tx account.Tx) error { return k.set(ctx, tx, k.version(u.ID, 2)) }, "set"},
		{func(tx account.Tx) error { return k.del(ctx, tx, u.ID) }, "delete"},
	} {
		err := s.Update(ctx, func(tx account.Tx) error { return cmp.Or(w.write(tx), errContract) })
		if !errors.Is(err, errContract) {
			t.Errorf("Update(%s) = %v, want the callback's error", w.name, err)
		}
		expectRecord(t, s, k, "after a rolled-back "+w.name, u.ID, &first)
	}
}

// listTOTP: ListTOTP pages by UserID, so ResealTOTP's walk meets every record
// once.
func (c *contract) listTOTP(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	users := make([]*access.User, 6)
	for i := range users {
		users[i] = mustUser(t, s, fresh("list"))
	}
	slices.SortFunc(users, func(a, b *access.User) int { return cmp.Compare(a.ID, b.ID) })
	written := map[int64]access.TOTP{}
	for i, u := range []*access.User{users[2], users[0], users[4], users[1], users[3]} {
		rec := newTOTP(u.ID, i)
		check(t, "SetTOTP", s.SetTOTP(ctx, rec))
		written[u.ID] = rec
	}
	check(t, "DeleteTOTP", s.DeleteTOTP(ctx, users[3].ID))
	delete(written, users[3].ID)
	want := []int64{users[0].ID, users[1].ID, users[2].ID, users[4].ID}
	all := walkTOTP(t, s, 2, len(want)+2)
	walked := make([]int64, 0, len(all))
	for _, rec := range all {
		walked = append(walked, rec.UserID)
		if w, ok := written[rec.UserID]; !ok || firstDiff(reflect.ValueOf(w), reflect.ValueOf(rec), "TOTP") != "" {
			t.Errorf("ListTOTP returned user %d's record unlike the one written", rec.UserID)
		}
	}
	if !slices.Equal(walked, want) {
		t.Errorf("a walk in pages of 2 met users %v, want %v", walked, want)
	}
	if page, err := s.ListTOTP(ctx, users[4].ID, 2); err != nil || len(page) != 0 {
		t.Errorf("ListTOTP after the last record = (%d records, %v), want none", len(page), err)
	}
}

// walkTOTP reads every TOTP record in pages of size, passing each page's
// last UserID, for at most pages pages; a page over size fails the test.
func walkTOTP(t *testing.T, s DirectStore, size, pages int) []access.TOTP {
	t.Helper()
	var all []access.TOTP
	after := int64(0)
	for range pages {
		page, err := s.ListTOTP(t.Context(), after, size)
		check(t, "ListTOTP", err)
		if len(page) > size {
			t.Fatalf("ListTOTP(%d, %d) returned %d records", after, size, len(page))
		}
		all = append(all, page...)
		if len(page) < size {
			break
		}
		after = page[len(page)-1].UserID
	}
	return all
}

// waitingUsers: rule 25, the waiting accounts oldest first.
func (c *contract) waitingUsers(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	waiting := func(name string, created time.Time) *access.User {
		u := newUser(name)
		u.CreatedAt, u.Enabled, u.WaitingApproval = created, false, true
		check(t, "CreateUser", s.CreateUser(ctx, u))
		return u
	}
	newest := waiting("newest", epoch.Add(2*time.Hour))
	mustUser(t, s, "enabled")
	disabled := newUser("disabled")
	disabled.Enabled = false
	check(t, "CreateUser", s.CreateUser(ctx, disabled))
	tieFirst := waiting("tie-first", epoch.Add(time.Hour))
	tieSecond := waiting("tie-second", epoch.Add(time.Hour))
	if tieSecond.ID < tieFirst.ID {
		tieFirst, tieSecond = tieSecond, tieFirst
	}
	ids := func(limit int) []int64 {
		t.Helper()
		us, err := s.UsersWaiting(ctx, limit)
		check(t, "UsersWaiting", err)
		out := make([]int64, 0, len(us))
		for i := range us {
			if u := &us[i]; !u.WaitingApproval || u.Enabled {
				t.Errorf("UsersWaiting returned user %d with WaitingApproval %t, Enabled %t", u.ID, u.WaitingApproval, u.Enabled)
			}
			out = append(out, us[i].ID)
		}
		return out
	}
	if got, want := ids(10), []int64{tieFirst.ID, tieSecond.ID, newest.ID}; !slices.Equal(got, want) {
		t.Errorf("UsersWaiting(10) = %v, want oldest CreatedAt first, ties by ID: %v", got, want)
	}
	if got, want := ids(2), []int64{tieFirst.ID, tieSecond.ID}; !slices.Equal(got, want) {
		t.Errorf("UsersWaiting(2) = %v, want %v", got, want)
	}
	approved := tieFirst.Clone()
	approved.Enabled, approved.WaitingApproval = true, false
	check(t, "UpdateUser", s.UpdateUser(ctx, approved))
	if got, want := ids(10), []int64{tieSecond.ID, newest.ID}; !slices.Equal(got, want) {
		t.Errorf("UsersWaiting after an approval = %v, want %v", got, want)
	}
}

// ssoMode: rule 26, the stored SSO mode and its set bit.
func (c *contract) ssoMode(t *testing.T) {
	read := func(t *testing.T, s account.SSOModeStore, when string, want account.SSOMode, wantSet bool) {
		t.Helper()
		mode, set, err := s.SSOMode(t.Context())
		if err != nil || mode != want || set != wantSet {
			t.Errorf("%s: SSOMode = (%d, set %t, %v), want (%d, set %t, nil)", when, mode, set, err, want, wantSet)
		}
	}
	t.Run("unset", func(t *testing.T) {
		read(t, c.store(t), "a new store", account.SSOAlongside, false)
	})
	t.Run("set_alongside", func(t *testing.T) {
		s := c.store(t)
		check(t, "SetSSOMode", s.SetSSOMode(t.Context(), account.SSOAlongside))
		read(t, s, "after SetSSOMode(SSOAlongside)", account.SSOAlongside, true)
	})
	t.Run("each_mode", func(t *testing.T) {
		s := c.store(t)
		for _, m := range []account.SSOMode{account.SSOOnly, account.SSOForLinked, account.SSOAlongside} {
			check(t, "SetSSOMode", s.SetSSOMode(t.Context(), m))
			read(t, s, "after a SetSSOMode", m, true)
		}
	})
	t.Run("rolls_back", func(t *testing.T) {
		s := c.store(t)
		err := s.Update(t.Context(), func(tx account.Tx) error {
			if err := tx.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
				return err
			}
			read(t, tx, "inside the Update that set it", account.SSOOnly, true)
			return errContract
		})
		if !errors.Is(err, errContract) {
			t.Fatalf("Update = %v, want the callback's error", err)
		}
		read(t, s, "after a rolled-back SetSSOMode", account.SSOAlongside, false)
	})
	t.Run("reopen", func(t *testing.T) {
		c.needReopen(t, "rule 26 (the mode and its set bit across a reopen)")
		for _, m := range []account.SSOMode{account.SSOAlongside, account.SSOForLinked} {
			s := c.store(t)
			check(t, "SetSSOMode", s.SetSSOMode(t.Context(), m))
			read(t, c.reopen(t, "rule 26", s), "after a reopen", m, true)
		}
	})
}

// sessionPolicies are three distinct policies rule 27's cases write.
var sessionPolicies = []account.SessionPolicy{
	{Timeouts: access.SessionTimeouts{Idle: 30 * time.Minute, TrustedIdle: 24 * time.Hour}, RequireSecondFactor: true},
	{Timeouts: access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 12 * time.Hour}},
	{Timeouts: access.SessionTimeouts{Idle: 15 * time.Minute, TrustedIdle: 7 * 24 * time.Hour}, RequireSecondFactor: true},
}

func readPolicy(t *testing.T, s account.SessionPolicyStore, when string, want account.SessionPolicy, wantSet bool) {
	t.Helper()
	p, set, err := s.SessionPolicy(t.Context())
	if err != nil || p != want || set != wantSet {
		t.Errorf("%s: SessionPolicy = (%+v, set %t, %v), want (%+v, set %t, nil)", when, p, set, err, want, wantSet)
	}
}

// sessionPolicy: rule 27, the stored session policy and its set bit.
func (c *contract) sessionPolicy(t *testing.T) {
	t.Run("unset", func(t *testing.T) {
		readPolicy(t, c.store(t), "a new store", account.SessionPolicy{}, false)
	})
	t.Run("set_zero", func(t *testing.T) {
		s := c.store(t)
		check(t, "SetSessionPolicy", s.SetSessionPolicy(t.Context(), account.SessionPolicy{}))
		readPolicy(t, s, "after SetSessionPolicy of the zero policy", account.SessionPolicy{}, true)
	})
	t.Run("each_policy", func(t *testing.T) {
		s := c.store(t)
		for _, p := range sessionPolicies {
			check(t, "SetSessionPolicy", s.SetSessionPolicy(t.Context(), p))
			readPolicy(t, s, "after a SetSessionPolicy", p, true)
		}
	})
	t.Run("rolls_back", c.sessionPolicyRollsBack)
	t.Run("reopen", func(t *testing.T) {
		c.needReopen(t, "rule 27 (the session policy and its set bit across a reopen)")
		for _, p := range append([]account.SessionPolicy{{}}, sessionPolicies...) {
			s := c.store(t)
			check(t, "SetSessionPolicy", s.SetSessionPolicy(t.Context(), p))
			readPolicy(t, c.reopen(t, "rule 27", s), "after a reopen", p, true)
		}
	})
}

// sessionPolicyRollsBack: a SetSessionPolicy in a failed Update leaves the
// previous policy, or none, in force.
func (c *contract) sessionPolicyRollsBack(t *testing.T) {
	failed := func(s DirectStore, inside bool) {
		t.Helper()
		err := s.Update(t.Context(), func(tx account.Tx) error {
			if serr := tx.SetSessionPolicy(t.Context(), sessionPolicies[1]); serr != nil {
				return serr
			}
			if inside {
				readPolicy(t, tx, "inside the Update that set it", sessionPolicies[1], true)
			}
			return errContract
		})
		if !errors.Is(err, errContract) {
			t.Fatalf("Update = %v, want the callback's error", err)
		}
	}
	s := c.store(t)
	check(t, "SetSessionPolicy", s.SetSessionPolicy(t.Context(), sessionPolicies[0]))
	failed(s, true)
	readPolicy(t, s, "after a rolled-back SetSessionPolicy", sessionPolicies[0], true)
	fresh := c.store(t)
	failed(fresh, false)
	readPolicy(t, fresh, "after the only SetSessionPolicy rolled back", account.SessionPolicy{}, false)
}
