package accesstest

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

var (
	hashType = reflect.TypeFor[access.Hash]()
	timeType = reflect.TypeFor[time.Time]()
	addrType = reflect.TypeFor[netip.Addr]()
)

// fidelity: rule 20.
func (c *contract) fidelity(t *testing.T) {
	t.Run("write_read", func(t *testing.T) {
		s := c.store(t)
		checkFidelity(t, writeFilled(t, s), s)
	})
	t.Run("token_reads", c.tokenReads)
	t.Run("update_read", func(t *testing.T) {
		s, ctx := c.store(t), t.Context()
		f := &filler{t: t}
		first := filled[access.User](f)
		check(t, "CreateUser", s.CreateUser(ctx, first))
		want := filled[access.User](f)
		want.ID = first.ID
		check(t, "UpdateUser", s.UpdateUser(ctx, want))
		got, _, err := s.UserByID(ctx, want.ID)
		check(t, "UserByID", err)
		if path := firstDiff(reflect.ValueOf(want).Elem(), reflect.ValueOf(got), "User"); path != "" {
			t.Errorf("rule 20: %s does not read back as UpdateUser wrote it", path)
		}
	})
	t.Run("rotate_read", func(t *testing.T) {
		s, ctx := c.store(t), t.Context()
		f := &filler{t: t}
		u := filled[access.User](f)
		check(t, "CreateUser", s.CreateUser(ctx, u))
		first := filled[access.Session](f)
		first.UserID = u.ID
		check(t, "CreateSession", s.CreateSession(ctx, first))
		next := filled[access.Session](f)
		next.ID, next.UserID, next.LastActivity = first.ID, u.ID, first.LastActivity.Add(time.Second)
		check(t, "RotateSession", s.RotateSession(ctx, account.Rotation{ID: first.ID, UserID: u.ID, ExpectHash: first.TokenHash, Next: *next}))
		got, _, err := s.SessionByHash(ctx, next.TokenHash)
		check(t, opSessionByHash, err)
		if path := firstDiff(reflect.ValueOf(next).Elem(), reflect.ValueOf(got), "Rotation.Next"); path != "" {
			t.Errorf("rule 20: %s does not read back as RotateSession wrote it", path)
		}
	})
	t.Run("reopen", func(t *testing.T) {
		c.needReopen(t, "rule 20 (fidelity across a reopen)")
		s := c.store(t)
		written := writeFilled(t, s)
		checkFidelity(t, written, c.reopen(t, "rule 20", s))
	})
}

// filler sets every exported field to a distinct non-zero value.
type filler struct {
	t *testing.T
	n int
}

func (f *filler) next() int {
	f.n++
	return f.n
}

// fill fills v, a settable value at path; a kind it cannot fill fails the
// test, so a field a later version adds is never skipped.
func (f *filler) fill(v reflect.Value, path string) {
	switch v.Type() {
	case hashType:
		v.Set(reflect.ValueOf(access.NewHash(fmt.Sprintf("fidelity-%d-%d", fixtureSeq.Add(1), f.next()))))
		return
	case timeType:
		v.Set(reflect.ValueOf(epoch.Add(time.Duration(f.next()) * 1001 * time.Millisecond)))
		return
	case addrType:
		v.Set(reflect.ValueOf(netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", f.next()))))
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		f.fillStruct(v, path)
	case reflect.String:
		v.SetString(fmt.Sprintf("%s-%d", path, f.next()))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32:
		v.Set(reflect.ValueOf(f.next()).Convert(v.Type()))
	case reflect.Uint64:
		// The top bit set: a store that narrows a 64-bit counter, such as
		// FailureCount.Revision, fails.
		v.SetUint(reflect.ValueOf(f.next()).Convert(v.Type()).Uint() | 1<<63)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Slice:
		f.fillSlice(v, path)
	case reflect.Pointer:
		e := reflect.New(v.Type().Elem())
		f.fill(e.Elem(), path)
		v.Set(e)
	default:
		f.t.Fatalf("rule 20: the filler cannot fill %s, of kind %s", path, v.Kind())
	}
}

func (f *filler) fillStruct(v reflect.Value, path string) {
	for i := range v.NumField() {
		if sf := v.Type().Field(i); sf.IsExported() {
			f.fill(v.Field(i), path+"."+sf.Name)
		}
	}
}

func (f *filler) fillSlice(v reflect.Value, path string) {
	s := reflect.MakeSlice(v.Type(), 2, 2)
	for i := range 2 {
		f.fill(s.Index(i), fmt.Sprintf("%s[%d]", path, i))
	}
	v.Set(s)
}

func filled[T any](f *filler) *T {
	v := new(T)
	f.fill(reflect.ValueOf(v).Elem(), reflect.TypeFor[T]().Name())
	return v
}

// fidelityRecords holds one written record of each type, as read back must
// show it.
type fidelityRecords struct {
	user        *access.User
	session     *access.Session
	passkey     *access.PasskeyCredential
	key         *access.Key
	token       *access.OneTimeToken
	attribution *access.KeyAttribution
	failure     *account.FailureCount
	log         *account.LogEntry
	totp        *access.TOTP
	recovery    *access.RecoveryCode
}

// writeFilled writes one filled record of each type through its SPI write
// and returns each as read back must show it: the store's assigned IDs and
// the LineageIDs append included.
func writeFilled(t *testing.T, s account.Store) *fidelityRecords {
	t.Helper()
	ctx, f := t.Context(), &filler{t: t}
	r := &fidelityRecords{}
	r.user = filled[access.User](f)
	check(t, "CreateUser", s.CreateUser(ctx, r.user))
	r.key = filled[access.Key](f)
	r.key.UserID = r.user.ID
	want := slices.Clone(r.key.LineageIDs)
	check(t, "CreateAPIKey", s.CreateAPIKey(ctx, r.key))
	want = append(want, r.key.ID)
	r.key.LineageIDs = want
	r.session = filled[access.Session](f)
	r.session.UserID = r.user.ID
	check(t, "CreateSession", s.CreateSession(ctx, r.session))
	r.passkey = filled[access.PasskeyCredential](f)
	r.passkey.UserID, r.passkey.RawFlags = r.user.ID, 0x1D
	r.passkey.UserPresent, r.passkey.UserVerified, r.passkey.BackupEligible, r.passkey.BackupState = access.DecodePasskeyFlags(0x1D)
	check(t, "CreatePasskey", s.CreatePasskey(ctx, r.passkey))
	r.token = filled[access.OneTimeToken](f)
	r.token.IssuedByUser, r.token.IssuedByKey = r.user.ID, r.key.ID
	check(t, "CreateOneTimeToken", s.CreateOneTimeToken(ctx, *r.token))
	r.attribution = filled[access.KeyAttribution](f)
	r.attribution.UserID, r.attribution.KeyLineage = r.user.ID, slices.Clone(r.key.LineageIDs)
	check(t, "CreateKeyAttribution", s.CreateKeyAttribution(ctx, r.attribution))
	r.failure = filled[account.FailureCount](f)
	check(t, "PutAuthFailure", s.PutAuthFailure(ctx, *r.failure))
	r.log = filled[account.LogEntry](f)
	r.log.Class = account.LogClassChange
	r.log.Event.Seq &^= 1 << 63 // rule 22 bounds Seq to 2^53 − 1
	check(t, "AppendLog", s.AppendLog(ctx, r.log))
	r.totp = filled[access.TOTP](f)
	r.totp.UserID = r.user.ID
	check(t, "SetTOTP", s.SetTOTP(ctx, *r.totp))
	r.recovery = filled[access.RecoveryCode](f)
	r.recovery.UserID = r.user.ID
	check(t, "SetRecoveryCode", s.SetRecoveryCode(ctx, *r.recovery))
	return r
}

// inviteShapes are the issuers an invite records: a session's account, a
// key with its account, an out-of-band actor's (neither), and a key's from
// before IssuedByUser (the key alone).
var inviteShapes = []struct {
	name          string
	byUser, byKey bool
}{{"session", true, false}, {"key", true, true}, {"out_of_band", false, false}, {"key_only", false, true}}

// tokenReads: an invite of each issuance shape reads back as written,
// every field set, through OneTimeTokenByHash, LiveOneTimeTokens,
// ConsumeOneTimeToken and DeleteOneTimeToken (rule 20).
func (c *contract) tokenReads(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	f := &filler{t: t}
	for _, shape := range inviteShapes {
		invite := func() *access.OneTimeToken {
			tok := filled[access.OneTimeToken](f)
			tok.Purpose, tok.ExpiresAt = access.PurposeInvite, epoch.Add(time.Hour)
			if !shape.byUser {
				tok.IssuedByUser = 0
			}
			if !shape.byKey {
				tok.IssuedByKey = 0
			}
			check(t, "CreateOneTimeToken", s.CreateOneTimeToken(ctx, *tok))
			return tok
		}
		want := map[string]*access.OneTimeToken{opTokenByHash: invite(), opLiveTokens: invite(), opConsumeToken: invite(), opDeleteToken: invite()}
		for path, got := range readInvites(t, s, want) {
			if got == nil {
				t.Errorf("rule 20: %s found no %s invite it was given", path, shape.name)
			} else if diff := firstDiff(reflect.ValueOf(want[path]).Elem(), reflect.ValueOf(got), "OneTimeToken"); diff != "" {
				t.Errorf("rule 20: %s does not answer the %s invite's %s as written", path, shape.name, diff)
			}
		}
	}
}

// readInvites reads each invite of want back through the read it is keyed
// by, nil for one that read did not find.
func readInvites(t *testing.T, s account.Store, want map[string]*access.OneTimeToken) map[string]*access.OneTimeToken {
	t.Helper()
	ctx := t.Context()
	got := map[string]*access.OneTimeToken{opTokenByHash: nil, opLiveTokens: nil, opConsumeToken: nil, opDeleteToken: nil}
	byHash, found, err := s.OneTimeTokenByHash(ctx, want[opTokenByHash].Hash)
	check(t, opTokenByHash, err)
	if found {
		got[opTokenByHash] = &byHash
	}
	live, err := s.LiveOneTimeTokens(ctx, []access.TokenPurpose{access.PurposeInvite}, epoch)
	check(t, opLiveTokens, err)
	if i := slices.IndexFunc(live, func(tok access.OneTimeToken) bool { return tok.ID == want[opLiveTokens].ID }); i >= 0 {
		got[opLiveTokens] = &live[i]
	}
	consumed, found, err := s.ConsumeOneTimeToken(ctx, want[opConsumeToken].Hash, epoch)
	check(t, opConsumeToken, err)
	if found {
		got[opConsumeToken] = &consumed
	}
	deleted, err := s.DeleteOneTimeToken(ctx, want[opDeleteToken].ID, access.PurposeInvite)
	check(t, opDeleteToken, err)
	got[opDeleteToken] = &deleted
	return got
}

func check(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// checkFidelity reads each record of w back from s through its by-key read
// and fails on the first field that differs, by its path.
func checkFidelity(t *testing.T, w *fidelityRecords, s account.Store) {
	t.Helper()
	ctx := t.Context()
	user, _, err := s.UserByID(ctx, w.user.ID)
	check(t, "UserByID", err)
	session, _, err := s.SessionByHash(ctx, w.session.TokenHash)
	check(t, opSessionByHash, err)
	key, _, err := s.APIKeyByHash(ctx, w.key.KeyHash)
	check(t, opKeyByHash, err)
	token, _, err := s.OneTimeTokenByHash(ctx, w.token.Hash)
	check(t, opTokenByHash, err)
	failure, _, err := s.AuthFailure(ctx, w.failure.FailureRef)
	check(t, "AuthFailure", err)
	passkeys, err := s.PasskeysByUserID(ctx, w.user.ID)
	check(t, "PasskeysByUserID", err)
	attributions, err := s.ListKeyAttributions(ctx)
	check(t, "ListKeyAttributions", err)
	entries, err := s.ListLog(ctx, account.LogRange{Limit: logPage})
	check(t, "ListLog", err)
	totp, _, err := s.TOTPByUserID(ctx, w.user.ID)
	check(t, "TOTPByUserID", err)
	recovery, _, err := s.RecoveryCodeByUserID(ctx, w.user.ID)
	check(t, "RecoveryCodeByUserID", err)
	pairs := []struct {
		want, got any
	}{
		{w.user, user},
		{w.session, session},
		{w.key, key},
		{w.token, &token},
		{w.failure, &failure},
		{w.passkey, byID(passkeys, w.passkey.ID, func(p access.PasskeyCredential) int64 { return p.ID })},
		{w.attribution, byID(attributions, w.attribution.ID, func(a access.KeyAttribution) int64 { return a.ID })},
		{w.log, byID(entries, int64(w.log.Event.Seq), func(e account.LogEntry) int64 { return int64(e.Event.Seq) })}, //nolint:gosec // G115: rule 22 bounds Seq to 2^53 − 1
		{w.totp, &totp},
		{w.recovery, &recovery},
	}
	for _, p := range pairs {
		want, got := reflect.ValueOf(p.want), reflect.ValueOf(p.got)
		if path := firstDiff(want.Elem(), got, want.Elem().Type().Name()); path != "" {
			t.Errorf("rule 20: %s does not read back as written", path)
		}
	}
}

func byID[T any](xs []T, id int64, idOf func(T) int64) *T {
	for i := range xs {
		if idOf(xs[i]) == id {
			return &xs[i]
		}
	}
	return nil
}

// firstDiff returns the path of the first field where got, a pointer that
// may be nil, differs from want, or "" when none does.
func firstDiff(want, got reflect.Value, path string) string {
	if got.Kind() == reflect.Pointer {
		if got.IsNil() {
			return path
		}
		got = got.Elem()
	}
	switch want.Type() {
	case hashType:
		w, _ := reflect.TypeAssert[access.Hash](want)
		g, _ := reflect.TypeAssert[access.Hash](got)
		return diffIf(!w.Equal(g), path)
	case timeType:
		w, _ := reflect.TypeAssert[time.Time](want)
		g, _ := reflect.TypeAssert[time.Time](got)
		return diffIf(!w.Equal(g), path)
	case addrType:
		w, _ := reflect.TypeAssert[netip.Addr](want)
		g, _ := reflect.TypeAssert[netip.Addr](got)
		return diffIf(w != g, path)
	}
	switch want.Kind() {
	case reflect.Struct:
		return structDiff(want, got, path)
	case reflect.Slice:
		return sliceDiff(want, got, path)
	case reflect.Pointer:
		return firstDiff(want.Elem(), got, path)
	default:
		return diffIf(!want.Equal(got), path)
	}
}

func structDiff(want, got reflect.Value, path string) string {
	for i := range want.NumField() {
		if sf := want.Type().Field(i); sf.IsExported() {
			if d := firstDiff(want.Field(i), got.Field(i), path+"."+sf.Name); d != "" {
				return d
			}
		}
	}
	return ""
}

func sliceDiff(want, got reflect.Value, path string) string {
	if want.Len() != got.Len() {
		return path
	}
	for i := range want.Len() {
		if d := firstDiff(want.Index(i), got.Index(i), fmt.Sprintf("%s[%d]", path, i)); d != "" {
			return d
		}
	}
	return ""
}

func diffIf(differs bool, path string) string {
	if differs {
		return path
	}
	return ""
}
