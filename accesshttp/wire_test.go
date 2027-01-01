package accesshttp

import (
	"encoding/json"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

var maskedTypes = []reflect.Type{reflect.TypeFor[masked.Secret](), reflect.TypeFor[access.Hash]()}

// heldSecrets names, by field path, every masked.Secret or access.Hash t holds
// at any depth.
func heldSecrets(t reflect.Type, path string, seen map[reflect.Type]bool) []string {
	if slices.Contains(maskedTypes, t) {
		return []string{path}
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return heldSecrets(t.Elem(), path+"[]", seen)
	case reflect.Struct:
		if seen[t] {
			return nil
		}
		seen[t] = true
		var out []string
		for f := range t.Fields() {
			out = append(out, heldSecrets(f.Type, path+"."+f.Name, seen)...)
		}
		return out
	default:
		return nil
	}
}

func TestRequestTypesHoldNoSecret(t *testing.T) {
	for i := range specs {
		if specs[i].request == nil {
			continue
		}
		if got := heldSecrets(specs[i].request, specs[i].request.Name(), map[reflect.Type]bool{}); len(got) != 0 {
			t.Errorf("%s request holds %v; request fields are strings the handler wraps", specs[i].name, got)
		}
	}
	t.Run("walker_reports_a_nested_secret", func(t *testing.T) {
		type inner struct{ Key masked.Secret }
		type outer struct {
			Name  string
			Items []inner
		}
		got := heldSecrets(reflect.TypeFor[outer](), "outer", map[reflect.Type]bool{})
		if !slices.Equal(got, []string{"outer.Items[].Key"}) {
			t.Errorf("walker = %v, want [outer.Items[].Key]", got)
		}
	})
}

// unsetFields names, by field path, every field of v that is zero, or zero
// in every element of a slice, skipping the paths in skip. A fixture with
// none sets every field its view can carry.
func unsetFields(v reflect.Value, path string, skip []string) []string {
	if slices.Contains(skip, path) {
		return nil
	}
	switch {
	case v.Type() == reflect.TypeFor[time.Time]() || v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8:
		if v.IsZero() || v.Kind() == reflect.Slice && v.Len() == 0 {
			return []string{path}
		}
		return nil
	case v.Kind() == reflect.Pointer:
		if v.IsNil() {
			return []string{path}
		}
		return unsetFields(v.Elem(), path, skip)
	case v.Kind() == reflect.Struct:
		var out []string
		for i := range v.NumField() {
			out = append(out, unsetFields(v.Field(i), path+"."+v.Type().Field(i).Name, skip)...)
		}
		return out
	case v.Kind() == reflect.Slice:
		if v.Len() == 0 {
			return []string{path}
		}
		out := unsetFields(v.Index(0), path+"[]", skip)
		for i := 1; i < v.Len(); i++ {
			still := unsetFields(v.Index(i), path+"[]", skip)
			out = slices.DeleteFunc(out, func(p string) bool { return !slices.Contains(still, p) })
		}
		return out
	default:
		if v.IsZero() {
			return []string{path}
		}
		return nil
	}
}

// TestViewsCarryEveryField holds each response view to its account value:
// every field of each want is set, so a view that drops or swaps a field
// fails.
func TestViewsCarryEveryField(t *testing.T) {
	created := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	user := &access.User{
		ID: 7, Username: "alice@home", DisplayName: "Alice", Rights: adminRights, Enabled: true, Owner: true,
		OIDC: access.OIDCIdentity{Issuer: testIssuer, Subject: "s"}, OIDCName: "alice@idp", CreatedAt: created, UpdatedAt: created.Add(time.Minute), ConfirmedAt: created,
	}
	wantUser := UserView{
		ID: 7, Username: "alice@home", DisplayName: "Alice", AddressConfirmed: true, Rights: []RightView{{Name: access.RightView, Counts: true}, {Name: "read", Counts: true}, {Name: access.RightUsers, Counts: true}, {Name: access.RightAPIKeys, Counts: true}}, Enabled: true, OIDCLinked: true, OIDCName: "alice@idp", Owner: true,
		CreatedAt: created, UpdatedAt: created.Add(time.Minute),
	}
	wantAccount := AccountView{
		ID: 7, Username: "alice@home", DisplayName: "Alice", AddressConfirmed: true, Rights: wantUser.Rights, OIDCLinked: true, OIDCName: "alice@idp", Owner: true, CreatedAt: created,
	}
	// unsetByDesign is the admin list's extras, and the KeyView fields one key
	// state cannot both set: a used or a paused key has no live previous secret.
	unsetByDesign := []string{
		"UserView.Methods", "UserView.MadeBy", "UserView.Self",
		"KeyView.PreviousUntil", "RotatedKeyView.LastUsedAt", "RotatedKeyView.Paused", "RotatedKeyView.PausedAbove",
	}
	methods := account.Methods{
		Locks:        []access.Method{access.MethodPassword, access.MethodTOTP},
		PasskeyCount: 2, HasPassword: true, OIDCLinked: true, OIDCAvailable: true, PasskeysAvailable: true,
		SecondFactorHeld: true, RecoveryCode: true, StepUpWithCode: true, StepUp: []access.Method{access.MethodPassword},
		TOTP: account.TOTPState{Since: created, Enrolled: true, Usable: true, Removable: true},
	}
	wantMethods := MethodsView{
		Locks:        []access.Method{access.MethodPassword, access.MethodTOTP},
		PasskeyCount: 2, Password: true, OIDCLinked: true, OIDCAvailable: true, PasskeysAvailable: true,
		SecondFactorHeld: true, RecoveryCode: true, StepUpWithCode: true, StepUp: []access.Method{access.MethodPassword},
		TOTP: TOTPView{Since: created, Enrolled: true, Usable: true, Removable: true},
	}
	at := func(h int) time.Time { return created.Add(time.Duration(h) * time.Hour) }
	me := account.Me{
		User: user, Methods: methods, CanLinkOIDC: true, SSOOnly: true, SingleUser: true, Mail: true,
		Current: account.CurrentSession{ID: "sess", Method: access.MethodPasskey, AuthTime: at(1), StepUpTime: at(4), IdleDeadline: at(2), AbsoluteDeadline: at(3), TrustedDevice: true},

		AddressWaiting: &account.AddressWaiting{Address: "alice@work.example", EndsAt: at(3), AgainAt: at(2), TriesLeft: 4, Failed: true},
	}
	wantMe := MeResponse{
		User: wantAccount, Methods: wantMethods, CanLinkOIDC: true, SSOOnly: true, Owner: true, SingleUser: true, Mail: true,
		Session: CurrentSessionView{ID: "sess", Method: access.MethodPasskey, AuthTime: at(1), StepUpTime: at(4), IdleDeadline: at(2), AbsoluteDeadline: at(3), TrustedDevice: true},

		AddressWaiting: &AddressWaitingView{Username: "alice@work.example", EndsAt: at(3), AgainAt: at(2), TriesLeft: 4, Failed: true},
	}
	wantSignedIn := SignedInResponse{User: wantAccount, SessionID: "sess"}
	wantPasskeySignedIn := PasskeySignedInResponse{User: wantAccount, SessionID: "sess", CloneWarning: true}
	listed := account.ListedUser{User: *user, PasskeyCount: 2, LocalMethodsDormant: true, RightsFromProvider: true, TOTP: true, TemporaryPasswordExpiresAt: at(4), Away: access.AwayRefused, NoWayIn: true, LinkMail: account.InviteMailFailed}
	listed.PasswordTries = account.FailedTries{Method: access.MethodPassword, Count: 12, Locked: true, WaitUntil: at(5), LastAt: at(2)}
	listed.User.PasswordHash = access.NewHash("$argon2id$stored")
	listed.User.WaitingApproval = true
	listed.User.MadeBy = []access.Maker{{UserID: 3, Name: "sam@home"}, {KeyID: 5, Name: "backup script"}}
	wantListed := wantUser
	wantListed.Methods = &UserMethodsView{Password: true, PasskeyCount: 2, LocalMethodsDormant: true, RightsFromProvider: true, TOTP: true, TemporaryPassword: &TemporaryPasswordView{ExpiresAt: at(4)}, WaitingApproval: true, Away: access.AwayRefused, NoWayIn: true, LinkMail: account.InviteMailFailed}
	wantListed.Methods.PasswordTries = &FailedTriesView{Method: access.MethodPassword, Count: 12, Locked: true, WaitUntil: at(5), LastAt: at(2)}
	wantListed.Self = true
	wantListed.MadeBy = []MakerView{{User: 3, Name: "sam@home"}, {Key: 5, Name: "backup script"}}
	passkey := account.Passkey{Credential: access.PasskeyCredential{
		ID: 2, Name: "laptop", RPID: testRPID, CreatedAt: at(1), LastUsedAt: at(2),
		BackupEligible: true, BackupState: true, CloneWarning: true, Transport: "usb,nfc", Attachment: access.AttachmentCrossPlatform,
	}, Removable: true}
	wantPasskey := PasskeyView{
		ID: 2, Name: "laptop", RPID: testRPID, CreatedAt: at(1), LastUsedAt: at(2),
		BackupEligible: true, BackedUp: true, CloneWarning: true, Removable: true,
		Transports: []string{"usb", "nfc"}, Attachment: access.AttachmentCrossPlatform,
	}
	session := access.Session{
		ID: "sess", Label: "laptop", UserAgent: "Firefox", LastIP: "192.0.2.1", AuthMethod: access.MethodPasskey,
		CreatedAt: at(1), LastActivity: at(2), AuthTime: at(3), StepUpTime: at(4), AbsoluteCap: 10 * time.Hour, TrustedDevice: true, BrowserID: "b1",
	}
	timeouts := access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 4 * time.Hour}
	wantSession := SessionView{
		ID: "sess", Label: "laptop", UserAgent: "Firefox", LastIP: "192.0.2.1", Method: access.MethodPasskey,
		CreatedAt: at(1), LastActivity: at(2), AuthTime: at(3), StepUpTime: at(4), IdleDeadline: at(6), AbsoluteDeadline: at(11), Current: true, TrustedDevice: true, BrowserID: "b1",
	}
	browser := account.ListedBrowser{ID: "b1", UserID: 7, UserAgent: "Firefox", LastIP: "192.0.2.1", FirstUsed: at(1), LastUsed: at(2), SignedIn: true, Current: true}
	wantBrowser := BrowserView{ID: "b1", UserAgent: "Firefox", LastIP: "192.0.2.1", FirstUsed: at(1), LastUsed: at(2), SignedIn: true, Current: true}
	state := account.State{
		SetupRequired: true, SetupTokenRequired: true, Restored: true, OwnerPasswordsOnly: true, SingleUser: true, PasswordLink: true, LoginTask: true, Passkeys: true, PasskeyLogin: true, OIDCProvider: "Authelia", OIDCUnreachable: "Zitadel", Secure: true, HTTPSOrigin: "https://app.example.com",
		HTTPSRequired: []account.HTTPSFeature{account.HTTPSSetup, account.HTTPSOIDC}, SSO: account.SSOOnly, TOTP: true,
		Registration: account.RegistrationApproval,
	}
	wantState := StateResponse{
		SetupRequired: true, SetupTokenRequired: true, Restored: true, OwnerPasswordsOnly: true, SingleUser: true, PasswordLink: true, LoginTask: true, Passkeys: true, PasskeyLogin: true, OIDCProvider: "Authelia", OIDCUnreachable: "Zitadel", Secure: true, HTTPSOrigin: "https://app.example.com",
		HTTPSRequired: []account.HTTPSFeature{account.HTTPSSetup, account.HTTPSOIDC}, SSO: account.SSONameOnly, TOTP: true,
		Registration: account.RegistrationNameApproval, PasswordLength: passwordBounds,
	}
	key := access.Key{
		ID: 5, UserID: 7, Label: "ci", KeyPrefix: "ak_7", KeySuffix: "wxyz", Rights: []string{"read", "write"},
		CreatedAt: at(1), ExpiresAt: at(4), LastUsedAt: at(2), LineageIDs: []int64{3, 5},
		PreviousHash: access.APIKeyHash("superseded"), PreviousUntil: at(5),
		Paused: true, PausedAbove: true,
	}
	wantKey := KeyView{
		ID: 5, UserID: 7, Username: "alice@home", Label: "ci", Prefix: "ak_7", Suffix: "wxyz", Rights: []RightView{{Name: "read", Counts: true}, {Name: "write"}},
		CreatedAt: at(1), ExpiresAt: at(4), LastUsedAt: at(2), ParentKeyID: 3, LineageIDs: []Number{3, 5}, Paused: true, PausedAbove: true,
	}
	rotated := key
	rotated.Paused, rotated.PausedAbove = false, false
	rotated.LastUsedAt = time.Time{}
	wantRotated := wantKey
	wantRotated.LastUsedAt, wantRotated.PreviousUntil = time.Time{}, at(5)
	wantRotated.Paused, wantRotated.PausedAbove = false, false
	token := account.ListedToken{IssuerLineage: []int64{3, 5}, Mail: account.InviteMailSent, Token: access.OneTimeToken{
		ID: "0123456789abcdef0123456789abcdef", Purpose: access.PurposeInvite, Rights: userRights, Username: "carol@home", IssuedByKey: 5, IssuedByUser: 3, CreatedAt: at(1), ExpiresAt: at(5),
	}}
	wantToken := TokenView{
		ID: "0123456789abcdef0123456789abcdef", Purpose: access.PurposeInvite, Rights: userRights, Username: "carol@home", IssuedByKey: 5, IssuedByUser: 3, IssuerLineage: []Number{3, 5},
		CreatedAt: at(1), ExpiresAt: at(5), Mail: account.InviteMailSent,
	}
	logPage := account.LogPage{
		Entries: []account.LogEntry{{
			At: at(2), IP: netip.MustParseAddr("192.0.2.9"), Class: account.LogClassChange,
			ActorLabel: "laptop", ActorUserAgent: "Firefox", ActorKeySuffix: "wxyz", ActorUsername: "root@home", Username: "new@home", FormerName: "old@home", Detail: "d",
			Event: account.Event{
				At: at(1), Kind: account.EventSSOModeChanged, Method: access.MethodPasskey, Added: []string{"read"}, Removed: []string{"write"},
				SessionIDs: []string{"s1", "s2"}, UserID: 7, KeyID: 5, PasskeyID: 2, Seq: 11, BrowserID: "b1", NewBrowser: true,
				SSOMode: account.SSOOnly, PreviousSSOMode: account.SSOForLinked,
				Actor: account.EventActor{SessionID: "sess", OutOfBand: "cli", UserID: 3, KeyID: 4},
			},
		}},
		Classes: []account.LogClassStats{{Class: account.LogClassChange, Count: 6, Evicted: 8}},
	}
	activity := account.ActivityPage{
		Entries:     []account.Activity{{LogEntry: logPage.Entries[0], By: account.ByKey}},
		FailedTries: []account.FailedTries{{Method: access.MethodTOTP, Count: 3, Locked: true, WaitUntil: at(3), LastAt: at(2)}},
	}
	wantActivity := ActivityView{
		Entries: []ActivityEntryView{{
			Seq: 11, At: at(2), OccurredAt: at(1), Kind: "sso_mode_changed", By: account.ByKey, IP: "192.0.2.9", Method: access.MethodPasskey,
			Added: []string{"read"}, Removed: []string{"write"}, Detail: "d", FormerName: "old@home", SessionIDs: []string{"s1", "s2"}, KeyID: 5, PasskeyID: 2, BrowserID: "b1", NewBrowser: true,
			Label: "laptop", UserAgent: "Firefox", KeySuffix: "wxyz",
		}},
		FailedTries: []FailedTriesView{{Method: access.MethodTOTP, Count: 3, Locked: true, WaitUntil: at(3), LastAt: at(2)}},
	}
	wantLogPage := SecurityLogView{
		Entries: []LogEntryView{{
			Seq: 11, At: at(2), OccurredAt: at(1), Class: account.LogClassChange, Kind: "sso_mode_changed",
			SSOMode: account.SSONameOnly, PreviousSSOMode: account.SSONameForLinked,
			IP: "192.0.2.9", Method: access.MethodPasskey, Added: []string{"read"}, Removed: []string{"write"}, Detail: "d", FormerName: "old@home", Username: "new@home",
			SessionIDs: []string{"s1", "s2"}, UserID: 7, KeyID: 5, PasskeyID: 2, BrowserID: "b1", NewBrowser: true,
			Actor: LogActorView{SessionID: "sess", OutOfBand: "cli", Label: "laptop", UserAgent: "Firefox", KeySuffix: "wxyz", Username: "root@home", UserID: 3, KeyID: 4},
		}},
		Classes: []LogClassView{{Class: account.LogClassChange, Count: 6, Evicted: 8}},
	}
	for _, tc := range []struct {
		got, want any
		name      string
	}{
		{name: "StateResponse", got: stateResponse(&state), want: wantState},
		{name: "Pending", got: *pendingView(&account.Pending{Ticket: masked.NewSecret("ticket"), Next: account.NextEnrol, Methods: []access.Method{access.MethodTOTP}, Recovered: true, ByLink: &account.ByLink{Username: "alice@home", APIKeys: 6, Invites: 1}}), want: Pending{Ticket: "ticket", Next: account.NextEnrol, Methods: []PendingMethod{PendingTOTP}, Recovered: true, ByLink: &PendingByLink{Username: "alice@home", APIKeys: 6, Invites: 1}}},
		{name: "UserView", got: userView(appRights, user), want: wantUser},
		{name: "MethodsView", got: methodsView(&methods), want: wantMethods},
		{name: "MeResponse", got: meResponse(appRights, &me), want: wantMe},
		{name: "SignedInResponse", got: signedInResponse(appRights, account.SignedIn{User: user, Session: access.Session{ID: "sess"}}), want: wantSignedIn},
		{name: "PasskeySignedInResponse", got: passkeySignedInResponse(appRights, account.SignedIn{User: user, Session: access.Session{ID: "sess"}, CloneWarning: true}), want: wantPasskeySignedIn},
		{name: "ListedUserView", got: listedUserView(appRights, &listed, 7), want: wantListed},
		{name: "PasskeyView", got: passkeyView(&passkey), want: wantPasskey},
		{name: "SessionView", got: sessionView(&session, timeouts, "sess"), want: wantSession},
		{name: "BrowserView", got: browserView(&browser), want: wantBrowser},
		{name: "ActivityView", got: activityView(&activity), want: wantActivity},
		{name: "KeyView", got: keyView(&key, []string{"read"}, "alice@home", at(3)), want: wantKey},
		{name: "RotatedKeyView", got: keyView(&rotated, []string{"read"}, "alice@home", at(3)), want: wantRotated},
		{name: "TokenView", got: tokenView(&token), want: wantToken},
		{name: "SecurityLogView", got: securityLogView(&logPage), want: wantLogPage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if unset := unsetFields(reflect.ValueOf(tc.want), tc.name, unsetByDesign); len(unset) != 0 {
				t.Fatalf("fixture leaves %v unset", unset)
			}
			if !reflect.DeepEqual(tc.got, tc.want) {
				t.Errorf("view %+v, want %+v", tc.got, tc.want)
			}
		})
	}
	t.Run("methods_one_field_at_a_time", func(t *testing.T) {
		for _, tc := range []struct {
			in   account.Methods
			want MethodsView
			name string
		}{
			{account.Methods{HasPassword: true}, MethodsView{Password: true}, "password"},
			{account.Methods{OIDCLinked: true}, MethodsView{OIDCLinked: true}, "oidc_linked"},
			{account.Methods{OIDCAvailable: true}, MethodsView{OIDCAvailable: true}, "oidc_available"},
			{account.Methods{PasskeysAvailable: true}, MethodsView{PasskeysAvailable: true}, "passkeys_available"},
			{account.Methods{PasskeyCount: 3}, MethodsView{PasskeyCount: 3}, "passkey_count"},
			{account.Methods{SecondFactorHeld: true}, MethodsView{SecondFactorHeld: true}, "second_factor_held"},
			{account.Methods{StepUpWithCode: true}, MethodsView{StepUpWithCode: true}, "step_up_with_code"},
			{account.Methods{StepUp: []access.Method{access.MethodPasskey}}, MethodsView{StepUp: []access.Method{access.MethodPasskey}}, "step_up"},
			{account.Methods{RecoveryCode: true}, MethodsView{RecoveryCode: true}, "recovery_code"},
			{account.Methods{TOTP: account.TOTPState{Enrolled: true}}, MethodsView{TOTP: TOTPView{Enrolled: true}}, "totp_enrolled"},
			{account.Methods{TOTP: account.TOTPState{Usable: true}}, MethodsView{TOTP: TOTPView{Usable: true}}, "totp_usable"},
			{account.Methods{TOTP: account.TOTPState{Removable: true}}, MethodsView{TOTP: TOTPView{Removable: true}}, "totp_removable"},
		} {
			tc.want.Locks = []access.Method{}
			if tc.want.StepUp == nil {
				tc.want.StepUp = []access.Method{}
			}
			if got := methodsView(&tc.in); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: view %+v, want %+v", tc.name, got, tc.want)
			}
		}
	})
	t.Run("passkey_flags_one_at_a_time", func(t *testing.T) {
		for _, tc := range []struct {
			in   account.Passkey
			want PasskeyView
			name string
		}{
			{account.Passkey{Credential: access.PasskeyCredential{BackupEligible: true}}, PasskeyView{BackupEligible: true}, "backup_eligible"},
			{account.Passkey{Credential: access.PasskeyCredential{BackupState: true}}, PasskeyView{BackedUp: true}, "backed_up"},
			{account.Passkey{Credential: access.PasskeyCredential{CloneWarning: true}}, PasskeyView{CloneWarning: true}, "clone_warning"},
			{account.Passkey{Removable: true}, PasskeyView{Removable: true}, "removable"},
		} {
			if got := passkeyView(&tc.in); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: view %+v, want %+v", tc.name, got, tc.want)
			}
		}
	})
	t.Run("log_mode_only_on_its_kind", func(t *testing.T) {
		e := account.LogEntry{Event: account.Event{Kind: account.EventMethodLocked, SSOMode: account.SSOOnly}}
		if v := logEntryView(&e); v.SSOMode != "" || v.PreviousSSOMode != "" {
			t.Errorf("a method_locked entry = mode %q, previous %q; want neither", v.SSOMode, v.PreviousSSOMode)
		}
	})
	t.Run("state_secure_encodes_empty_list", func(t *testing.T) {
		b, err := json.Marshal(stateResponse(&account.State{Secure: true}))
		if err != nil || !strings.Contains(string(b), `"https_required":[]`) || strings.Contains(string(b), "https_origin") {
			t.Errorf("secure state encodes %s (%v), want \"https_required\":[] and no https_origin", b, err)
		}
	})
	t.Run("session_not_current", func(t *testing.T) {
		if got := sessionView(&session, timeouts, "other@home"); got.Current {
			t.Errorf("view %+v of another session is current", got)
		}
	})
	t.Run("listed_user_without_password", func(t *testing.T) {
		got := listedUserView(appRights, &account.ListedUser{User: *user}, 1)
		if got.Methods == nil || *got.Methods != (UserMethodsView{}) || got.MadeBy != nil {
			t.Errorf("view %+v, methods %+v; want no password, no passkey and nobody who made them", got, got.Methods)
		}
	})
	t.Run("key_rights_owned_and_never_null", func(t *testing.T) {
		k := key
		k.Rights = []string{"read"}
		v := keyView(&k, nil, "", at(3))
		k.Rights[0] = "write"
		if v.Rights[0].Name != "read" {
			t.Errorf("view rights %v follow the key's slice", v.Rights)
		}
		k.Rights = nil
		b, err := json.Marshal(keyView(&k, nil, "", at(3)))
		if err != nil || !strings.Contains(string(b), `"rights":[]`) {
			t.Errorf("view of a key without rights encodes %s (%v), want \"rights\":[]", b, err)
		}
	})
	t.Run("previous_until_only_while_the_previous_secret_verifies", func(t *testing.T) {
		k := rotated
		if v := keyView(&k, nil, "", at(5)); !v.PreviousUntil.IsZero() {
			t.Errorf("at the bound previous_until %v, want absent", v.PreviousUntil)
		}
		k.PreviousHash = access.Hash{}
		if v := keyView(&k, nil, "", at(3)); !v.PreviousUntil.IsZero() {
			t.Errorf("with no previous secret previous_until %v, want absent", v.PreviousUntil)
		}
	})
	t.Run("fixture_check_reports_an_unset_field", func(t *testing.T) {
		v := SecurityLogView{Entries: wantLogPage.Entries, Classes: []LogClassView{{Class: account.LogClassChange, Count: 6}}}
		if got := unsetFields(reflect.ValueOf(v), "SecurityLogView", nil); !slices.Equal(got, []string{"SecurityLogView.Classes[].Evicted"}) {
			t.Errorf("unsetFields = %v, want [SecurityLogView.Classes[].Evicted]", got)
		}
	})
}

// TestLogEntryViewJSON holds the omitempty keys to an entry that sets none
// of them: the golden fixture sets every field, so it cannot catch one.
func TestLogEntryViewJSON(t *testing.T) {
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	e := account.LogEntry{At: at, Class: account.LogClassChange, Event: account.Event{At: at, Kind: account.EventPasswordChanged, Seq: 9}}
	b, err := json.Marshal(logEntryView(&e))
	if err != nil {
		t.Fatal(err)
	}
	keys := jsonKeys(t, b)
	if got, want := slices.Sorted(maps.Keys(keys)), []string{"actor", "at", "class", "kind", "occurred_at", "seq"}; !slices.Equal(got, want) {
		t.Errorf("keys %q of %s, want %q", got, b, want)
	}
	if got := string(keys["actor"]); got != "{}" {
		t.Errorf("actor %s, want {} for the zero actor", got)
	}
}

func TestSecurityLogViewJSON(t *testing.T) {
	page := account.LogPage{Classes: []account.LogClassStats{{Class: account.LogClassChange}, {Class: account.LogClassSession}}}
	b, err := json.Marshal(securityLogView(&page))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"entries":[],"classes":[{"class":"change","count":0,"evicted":0},{"class":"session","count":0,"evicted":0}]}`
	if string(b) != want {
		t.Errorf("empty page encodes %s, want %s", b, want)
	}
}

// TestPendingMethodsAreMethods checks that pendingView's conversion keeps a
// value: every PendingMethod is an access.Method constant (the
// four ticket methods).
func TestPendingMethodsAreMethods(t *testing.T) {
	pending, _ := enumValues(t, reflect.TypeFor[PendingMethod]())
	methods, _ := enumValues(t, reflect.TypeFor[access.Method]())
	want := []string{"totp", "passkey", "recovery_code", "password"}
	if !slices.Equal(pending, want) {
		t.Errorf("PendingMethod values = %v, want %v", pending, want)
	}
	for _, m := range pending {
		if !slices.Contains(methods, m) {
			t.Errorf("PendingMethod %q is no access.Method", m)
		}
	}
}

// An owner's own account says what they may tick on a key. Somebody in the list of people
// has only what a form can send back.
func TestViewsOfRightsForKeysAlone(t *testing.T) {
	t.Parallel()
	app := []account.Right{{Name: "read"}, {Name: access.RightUsers}, {Name: access.RightSignIn, KeysOnly: true}, {Name: access.RightBackups, KeysOnly: true}}
	names := func(views []RightView) (out []string) {
		for _, v := range views {
			out = append(out, v.Name)
		}
		return out
	}
	owner, admin := &access.User{Owner: true}, &access.User{Rights: []string{"read", access.RightUsers}}
	for name, tc := range map[string]struct {
		got  []RightView
		want []string
	}{
		"owner_of_themselves": {accountView(app, owner).Rights, []string{"read", access.RightUsers, access.RightSignIn, access.RightBackups}},
		"admin_of_themselves": {accountView(app, admin).Rights, []string{"read", access.RightUsers, access.RightBackups}},
		"owner_in_the_list":   {userView(app, owner).Rights, []string{"read", access.RightUsers}},
		"admin_in_the_list":   {userView(app, admin).Rights, []string{"read", access.RightUsers}},
	} {
		if got := names(tc.got); !slices.Equal(got, tc.want) {
			t.Errorf("%s: rights = %v, want %v", name, got, tc.want)
		}
	}
}
