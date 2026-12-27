package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// changeLeads is docs/security-log.md's leading kind per operation: the
// kind of each change's first entry, one per change the call commits, in
// commit order. A row lists none for a call that commits no entry.
var changeLeads = map[string][]account.EventKind{
	"IssueSetupToken":                  {account.EventSetupTokenIssued},
	"RecordRefusal":                    {account.EventRefused},
	"SetupWithPassword":                {account.EventUserCreated},
	"RegisterPassword":                 {account.EventUserCreated},
	"RegisterPasskeyFinish":            {account.EventUserCreated},
	"PasswordLogin":                    {account.EventSignedIn},
	"SignInWithCode":                   {account.EventSignedIn},
	"SecondFactorPasskeyFinish":        {account.EventSignedIn},
	"SignInWithRecoveryCode":           nil,
	"PendingTOTPFinish":                {account.EventRecoveryCodeUsed},
	"PendingPasskeyFinish":             {account.EventRecoveryCodeUsed},
	"SetCredentialPassword":            {account.EventPasswordSet},
	"SetCredentialPasskeyFinish":       {account.EventPasskeyAdded},
	"PasskeyLoginFinish":               {account.EventSignedIn},
	"OIDCFinish":                       {account.EventSignedIn},
	"AcceptInvitePassword":             {account.EventUserCreated},
	"CreatePendingOIDC":                {account.EventUserCreated},
	"LinkPendingOIDCByAdmin":           {account.EventOIDCLinked},
	"Logout":                           {account.EventSessionRevoked},
	"UpdateProfile":                    nil,
	"StepUpPassword":                   {account.EventSteppedUp},
	"StepUpCode":                       {account.EventSteppedUp},
	"RemoveTOTP":                       {account.EventTOTPRemoved},
	"StepUpPasskeyFinish":              {account.EventSteppedUp},
	"RenamePasskey":                    nil,
	"RenameSession":                    nil,
	"RevokeSession":                    {account.EventSessionRevoked},
	"RenameAPIKey":                     nil,
	"RevokeAPIKey":                     {account.EventKeyRevoked},
	"SetPassword":                      {account.EventPasswordChanged},
	"RemovePassword":                   {account.EventPasswordRemoved},
	"FinishTOTP":                       {account.EventTOTPAdded},
	"RegenerateRecoveryCode":           {account.EventRecoveryCodeReplaced},
	"PasskeyRegisterFinish":            {account.EventPasskeyAdded},
	"RemovePasskey":                    {account.EventPasskeyRemoved},
	"RevokeOtherSessions":              {account.EventUserSessionsRevoked},
	"LinkPendingOIDC":                  {account.EventOIDCLinked},
	"RotateAPIKey":                     {account.EventKeyRotated},
	"UnlinkOIDC":                       {account.EventOIDCUnlinked},
	"RevokeAnyAPIKey":                  {account.EventKeyRevoked},
	"CreateUser":                       {account.EventUserCreated},
	"UpdateUser":                       {account.EventUserDisabled},
	"ApplySSO":                         {account.EventSSOModeChanged},
	"MigrateSSO":                       {account.EventSSOModeChanged},
	"SetOwner":                         {account.EventOwnerSet},
	"DeleteUser":                       {account.EventUserDeleted},
	"AdminUnlinkOIDC":                  {account.EventOIDCUnlinked},
	"AdminRelinkOIDC":                  {account.EventOIDCUnlinked},
	"SetTemporaryPassword":             {account.EventTemporaryPasswordSet},
	"ResetSecondFactor":                {account.EventSecondFactorReset},
	"CreateInvite":                     {account.EventInviteIssued},
	"CreateAPIKey":                     {account.EventKeyMinted},
	"UpdateUser_enable":                {account.EventUserEnabled},
	"UpdateUser_approve":               {account.EventUserApproved},
	"FinishTOTP_replace":               {account.EventTOTPReplaced},
	"SignInWithCode_refused":           {account.EventSecondFactorFailed},
	"PasswordLogin_temporary_password": {account.EventTemporaryPasswordUsed},
	"SetOwner_remove":                  {account.EventOwnerRemoved},
	"OIDCFinish_role_synced":           {account.EventSignedIn},
	"OIDCFinish_not_admitted":          {account.EventOIDCNotAdmitted},
	"SetPassword_first":                {account.EventPasswordSet},
	"SetPassword_ends_a_lock":          {account.EventPasswordChanged},
	"UpdateUser_role":                  {account.EventRoleChanged},
	"UpdateUser_disable_lowers_role":   {account.EventUserDisabled},
}

// leadVariants are operations run where they write side effects the
// catalogue's calls do not: a lock ended, a role lowered.
func leadVariants() []operation {
	return []operation{
		{name: "SetPassword_ends_a_lock", class: classRecentAuth, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			u := w.owner(t, p)
			storeFailure(t, w.mem, w.svc, account.FailureCount{Method: access.MethodPassword, Trusted: true, Count: account.FailureCap, Locked: true, LockedAt: time.Now().Add(-time.Hour).Truncate(time.Second)}, u.Username)
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.SetPassword(ctx, w.client, p, access.NewSecret(goodPassword), access.NewSecret(newPassword))
				return err
			}}
		}},
		{name: "UpdateUser_role", class: classManageUsers, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := w.user(t)
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.UpdateUser(ctx, p, target.ID, account.UserChange{Role: new(access.RoleAdmin)})
				return err
			}}
		}},
		{name: "UpdateUser_disable_lowers_role", class: classManageUsers, prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			target := mustUser(t, w.mem, w.name("admin"), access.RoleAdmin)
			return opCall{run: func(ctx context.Context) error {
				_, err := w.svc.UpdateUser(ctx, p, target.ID, account.UserChange{Role: new(access.RoleUser), Enabled: new(false)})
				return err
			}}
		}},
	}
}

// TestEveryChangeLeadsWithItsOperation: each change's first entry is the
// operation's own kind, and its side effects (locks ended, sessions ended,
// keys revoked, factors removed) follow it, so a reader that folds a
// change by its first entry names the act and not a consequence.
func TestEveryChangeLeadsWithItsOperation(t *testing.T) {
	t.Parallel()
	ops := slices.Concat(operations(), stateVariants(), leadVariants())
	for _, op := range ops {
		if op.readOnly {
			continue
		}
		want, listed := changeLeads[op.name]
		if !listed {
			t.Errorf("%s has no changeLeads row", op.name)
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{empty: op.empty, rules: op.rules})
			call := op.prep(t, w, w.actorFor(t, op.class))
			before := logOf(t, w.mem)
			if err := call.run(t.Context()); err != nil {
				t.Fatalf("%s = %v", op.name, err)
			}
			changes := changesOf(t, logSince(t, w.mem, before))
			var got []account.EventKind
			for _, c := range changes {
				got = append(got, c[0].Event.Kind)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s committed changes led by %v, want %v (entries %v)", op.name, got, want, entryKinds(changes))
			}
		})
	}
}

// TestReenabledFollowsTheLead: a correct secret that clears its own
// reported lock journals method_reenabled after the operation's own entry.
func TestReenabledFollowsTheLead(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		run  func(t *testing.T, p *pwFixture, hk *armed, u *access.User, pw access.Secret) error
		name string
		lead account.EventKind
		// temporary issues a temporary password before the failures,
		// since an issue deletes the password's failure records.
		temporary bool
	}{
		{name: "password_sign_in", lead: account.EventSignedIn, run: func(t *testing.T, p *pwFixture, hk *armed, _ *access.User, _ access.Secret) error {
			sweepOnce(t, hk, p.svc)
			_, err := p.login(t.Context(), clientAt(1), "alice", goodPassword)
			return err
		}},
		{name: "temporary_password", lead: account.EventTemporaryPasswordUsed, temporary: true, run: func(t *testing.T, p *pwFixture, hk *armed, _ *access.User, pw access.Secret) error {
			sweepOnce(t, hk, p.svc)
			out, err := p.svc.PasswordLogin(t.Context(), clientAt(1), account.Credentials{Username: "alice", Password: pw})
			if err == nil && out.Pending == nil {
				return errors.New("a temporary password signed in, want a pending sign-in")
			}
			return err
		}},
		{name: "step_up_password", lead: account.EventSteppedUp, run: func(t *testing.T, p *pwFixture, hk *armed, u *access.User, _ access.Secret) error {
			pr := p.sessionPrincipal(t, u, time.Now().Add(-time.Hour))
			sweepOnce(t, hk, p.svc)
			_, err := p.stepUp(t.Context(), clientAt(1), pr, goodPassword)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var hk armed
			p := newPW(t, pwOptions{hooks: account.Hooks{BeforeVerify: hk.hook}})
			u := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
			var pw access.Secret
			if tc.temporary {
				issued, err := p.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), u.ID, account.TemporaryPasswordOptions{})
				if err != nil {
					t.Fatalf("SetTemporaryPassword = %v", err)
				}
				pw = issued.Password
			}
			p.failN(t, clientAt(1), "alice", account.FailureCap-1)
			before := logOf(t, p.mem)
			if err := tc.run(t, p, &hk, u, pw); err != nil {
				t.Fatalf("the right secret at FailureCap-1 = %v", err)
			}
			entries := logSince(t, p.mem, before)
			var kinds []account.EventKind
			for i := range entries {
				kinds = append(kinds, entries[i].Event.Kind)
			}
			if !slices.Contains(kinds, account.EventMethodReenabled) {
				t.Fatalf("entries %v, want a method_reenabled of the lock the sweep reported", kinds)
			}
			reenabled := slices.Index(kinds, account.EventMethodReenabled)
			if lead := slices.Index(kinds, tc.lead); lead < 0 || lead > reenabled || kinds[slices.IndexFunc(kinds, func(k account.EventKind) bool { return k != account.EventMethodLocked })] != tc.lead {
				t.Errorf("entries %v, want %s leading its change, before method_reenabled", kinds, tc.lead)
			}
		})
	}
}

// changesOf groups entries, ascending, by Event.Change, failing on an
// entry whose change does not start at or before it.
func changesOf(t *testing.T, entries []account.LogEntry) [][]account.LogEntry {
	t.Helper()
	var out [][]account.LogEntry
	for _, e := range entries {
		if n := len(out); n > 0 && out[n-1][0].Event.Change == e.Event.Change {
			out[n-1] = append(out[n-1], e)
			continue
		}
		if e.Event.Change != e.Event.Seq {
			t.Fatalf("entry %d (%s) opens a change but has Change %d", e.Event.Seq, e.Event.Kind, e.Event.Change)
		}
		out = append(out, []account.LogEntry{e})
	}
	return out
}

func entryKinds(changes [][]account.LogEntry) [][]account.EventKind {
	out := make([][]account.EventKind, len(changes))
	for i, c := range changes {
		for j := range c {
			out[i] = append(out[i], c[j].Event.Kind)
		}
	}
	return out
}
