package accesshttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/doc"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

const regenerateGolden = "UPDATE_GOLDEN=1 go test ./accesshttp/ -run '^TestGoldenWire$'"

// wireDir is where the TypeScript half reads the fixtures; the module
// cache holds no web/, so a run there has nothing to compare against.
const wireDir = "../web/testdata/wire"

// opaque reports a route body that is not a struct: another package's
// encoding sent as it is (Signals, the passkey engine's), whose fixture that
// package's golden writes into wireDir and whose members types.json does not
// list.
func opaque(typ reflect.Type) bool { return typ.Kind() != reflect.Struct }

// engineFiles is the fixture file of each opaque route body, which
// TestGoldenWire neither writes nor removes.
func engineFiles(routes []Route) map[string]bool {
	files := map[string]bool{}
	for _, rt := range routes {
		for _, typ := range []reflect.Type{rt.Request, rt.Response} {
			if typ != nil && opaque(typ) {
				files[typ.Name()+".json"] = true
			}
		}
	}
	return files
}

// fixture is one wire file: a request or response value, written as the
// browser sends or receives it.
type fixture struct {
	value any
	name  string
	// absent is the JSON key a variant leaves out; such a variant is not a
	// type's main fixture and is not walked for zero fields.
	absent  string
	request bool
}

var (
	goldenTime   = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	goldenLater  = time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	goldenRights = []string{"read", "users"}
	goldenTrue   = true
	goldenName   = "carol@home"
)

func goldenAccount() AccountView {
	u := goldenUser()
	return AccountView{
		ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Rights: u.Rights, OIDCLinked: true, OIDCName: u.OIDCName, Owner: true,
		CreatedAt: u.CreatedAt, AddressConfirmed: true,
	}
}

func goldenUser() UserView {
	return UserView{
		ID: 7, Username: "alice@example.com", DisplayName: "Alice", Rights: []RightView{{Name: "read", Counts: true}, {Name: "gone"}}, Self: true, Enabled: true, OIDCLinked: true, OIDCName: "alice@login.example.com", Owner: true,
		CreatedAt: goldenTime, UpdatedAt: goldenLater, AddressConfirmed: true, MadeBy: []MakerView{{User: 3, Name: "sam@home"}, {Key: 5, Name: "backup script"}}, Methods: &UserMethodsView{
			Password: true, PasskeyCount: 2, LocalMethodsDormant: true, RightsFromProvider: true, TOTP: true, WaitingApproval: true, Away: access.AwayRefused, NoWayIn: true, LinkMail: account.InviteMailSent,
			PasswordTries:     &FailedTriesView{Method: access.MethodPassword, Count: 12, Locked: true, WaitUntil: goldenLater, LastAt: goldenTime},
			TemporaryPassword: &TemporaryPasswordView{ExpiresAt: goldenLater},
		},
	}
}

func goldenMethods() MethodsView {
	return MethodsView{
		Locks:    []access.Method{access.MethodPassword},
		Password: true, PasskeyCount: 1, OIDCLinked: true, OIDCAvailable: true, PasskeysAvailable: true,
		SecondFactorHeld: true, RecoveryCode: true, StepUpWithCode: true,
		StepUp: []access.Method{access.MethodPassword, access.MethodPasskey, access.MethodOIDC, access.MethodTOTP},
		TOTP:   TOTPView{Since: goldenTime, Enrolled: true, Usable: true, Removable: true},
	}
}

func goldenKey() KeyView {
	return KeyView{
		ID: 5, UserID: 7, Username: "alice@home", Label: "ci", Prefix: "ak_7", Suffix: "wxyz", Rights: []RightView{{Name: "read", Counts: true}, {Name: "write"}},
		CreatedAt: goldenTime, ExpiresAt: goldenLater, LastUsedAt: goldenTime, PreviousUntil: goldenLater, ParentKeyID: 3, Paused: true, PausedAbove: true,
		LineageIDs: []Number{3, 5},
	}
}

// goldenAssertion is a passkey assertion in the browser's credential JSON
// (WebAuthn Level 3 §5.1 toJSON), as the client sends one in a proof.
const goldenAssertion = `{"id":"Y3JlZA","rawId":"Y3JlZA","type":"public-key","authenticatorAttachment":"platform",` +
	`"response":{"authenticatorData":"YXV0aA","clientDataJSON":"Y2xpZW50","signature":"c2ln","userHandle":"aGFuZGxl"},` +
	`"clientExtensionResults":{}}`

// goldenAttempt is a pending attempt's name: 128 bits, unpadded base64url.
const goldenAttempt = "S2l6UvVgV3m0Z-1qT3_fXA"

// fixtures is every wire file the tests write, request fixtures first.
func fixtures() []fixture {
	return []fixture{
		{name: "SetupPasswordRequest", request: true, value: SetupPasswordRequest{Token: "fixture-setup-token", Username: "owner@home", Password: "fixture-password", SetupChoice: json.RawMessage(`{"name":"backup","mode":"settings_only"}`)}},
		{name: "SetupPasswordRequest.noToken", absent: "token", request: true, value: SetupPasswordRequest{Username: "owner@home", Password: "fixture-password"}},
		{name: "CodeRequest", request: true, value: CodeRequest{Ticket: "fixture-ticket", Code: "123456"}},
		{name: "TicketRequest", request: true, value: TicketRequest{Ticket: "fixture-ticket"}},
		{name: "PasswordForgotRequest", request: true, value: PasswordForgotRequest{Username: "alice@home"}},
		{name: "SetPasswordRequest", request: true, value: SetPasswordRequest{Ticket: "fixture-ticket", Password: "fixture-password", KeepKeys: true}},
		{name: "SetPasskeyBeginRequest", request: true, value: SetPasskeyBeginRequest{Ticket: "fixture-ticket", KeepKeys: true}},
		{name: "PendingLinkByAdminRequest", request: true, value: PendingLinkByAdminRequest{Attempt: goldenAttempt, Username: "alice@home", TemporaryPassword: "fixture-temporary-password"}},
		{name: "PendingAttemptRequest", request: true, value: PendingAttemptRequest{Attempt: goldenAttempt}},
		{name: "AddressRequest", request: true, value: AddressRequest{Username: "alice@home"}},
		{name: "AddressCodeRequest", request: true, value: AddressCodeRequest{Code: "123456"}},
		{name: "StepUpCodeRequest", request: true, value: StepUpCodeRequest{Code: "123456"}},
		{name: "TOTPFinishRequest", request: true, value: TOTPFinishRequest{Ticket: "fixture-ticket", Code: "123456", CurrentCode: "654321"}},
		{name: "TOTPFinishRequest.noCurrent", absent: "current_code", request: true, value: TOTPFinishRequest{Ticket: "fixture-ticket", Code: "123456"}},
		{name: "SecondFactorProof", request: true, value: SecondFactorProof{Code: "123456"}},
		{name: "SecondFactorProof.passkey", request: true, value: SecondFactorProof{Ceremony: "c1", Assertion: json.RawMessage(goldenAssertion)}},
		{name: "FactorRemovalRequest", request: true, value: FactorRemovalRequest{Code: "123456", EndOtherSessions: true}},
		{name: "FactorRemovalRequest.passkey", request: true, value: FactorRemovalRequest{Ceremony: "c1", Assertion: json.RawMessage(goldenAssertion), EndOtherSessions: true}},
		{name: "AuthenticationResponseJSON", request: true, value: AuthenticationResponseJSON{
			ID: "Y3JlZA", RawID: "Y3JlZA", Type: "public-key", AuthenticatorAttachment: "platform", ClientExtensionResults: json.RawMessage(`{}`),
			Response: AuthenticatorAssertionResponseJSON{AuthenticatorData: "YXV0aA", ClientDataJSON: "Y2xpZW50", Signature: "c2ln", UserHandle: "aGFuZGxl"},
		}},
		{name: "RegistrationResponseJSON", request: true, value: RegistrationResponseJSON{
			ID: "Y3JlZA", RawID: "Y3JlZA", Type: "public-key", AuthenticatorAttachment: "cross-platform", ClientExtensionResults: json.RawMessage(`{"credProps":{"rk":true}}`),
			Response: AuthenticatorAttestationResponseJSON{
				ClientDataJSON: "Y2xpZW50", AuthenticatorData: "YXV0aA", PublicKey: "cHVi", PublicKeyAlgorithm: -7,
				AttestationObject: "YXR0", Transports: []string{"hybrid", "internal"},
			},
		}},
		{name: "LoginRequest", request: true, value: LoginRequest{Username: "alice@home", Password: "fixture-password", SolvedTask: "AQEAAAPoAAAwAAAAAAAAAABhAAAAAGs4alGExalyi_gVQDdkQT_A2pzdAAAAJw"}},
		{name: "LoginTaskResponse", value: LoginTaskResponse{Task: "AQEAAAPoAAAwAAAAAAAAAABhAAAAAGs4alGExalyi_gVQDdkQT_A2pzdsnNKoTP5sqbwxiTibcbi5g"}},
		{name: "RedirectRequest", request: true, value: RedirectRequest{Redirect: "/settings"}},
		{name: "InviteAcceptRequest", request: true, value: InviteAcceptRequest{Token: "fixture-invite-token", Password: "fixture-password"}},
		{name: "ProfileRequest", request: true, value: ProfileRequest{DisplayName: "Alice"}},
		{name: "PasswordRequest", request: true, value: PasswordRequest{Password: "fixture-password", Code: "123456"}},
		{name: "PasswordRequest.noCode", absent: "code", request: true, value: PasswordRequest{Password: "fixture-password"}},
		{name: "PasswordChangeRequest", request: true, value: PasswordChangeRequest{CurrentPassword: "fixture-old-password", Password: "fixture-password", KeepKeys: true}},
		{name: "PasswordChangeRequest.noCurrent", absent: "current_password", request: true, value: PasswordChangeRequest{Password: "fixture-password"}},
		{name: "PasswordRemoveRequest", request: true, value: PasswordRemoveRequest{CurrentPassword: "fixture-password"}},
		{name: "NameRequest", request: true, value: NameRequest{Name: "laptop"}},
		{name: "KeyRightsRequest", request: true, value: KeyRightsRequest{Rights: []string{"read", "write"}}},
		{name: "NewKeyRequest", request: true, value: NewKeyRequest{Label: "ci", Rights: []string{"read"}, ExpiresInDays: 30}},
		{name: "NewUserRequest", request: true, value: NewUserRequest{Username: "bob@home", Rights: plainRights}},
		{name: "UserUpdateRequest", request: true, value: UserUpdateRequest{Rights: &goldenRights, Enabled: &goldenTrue, Username: &goldenName}},
		{name: "FactorsView", value: FactorsView{TOTP: true, RecoveryCode: true, Passkeys: []HeldPasskeyView{{ID: 3, Name: "phone", CreatedAt: goldenTime, LastUsedAt: goldenLater}}}},
		{name: "BrowserForgetRequest", request: true, value: BrowserForgetRequest{ID: "0123456789abcdef0123456789abcdef"}},
		{name: "LostRequest", request: true, value: LostRequest{Passkeys: []Number{3}, TOTP: true, RecoveryCode: true, KeepKeys: true}},
		{name: "WayBackResponse", value: WayBackResponse{Mail: account.InviteMailWaiting, TemporaryPassword: &TemporaryPasswordResponse{ExpiresAt: goldenLater, TemporaryPassword: "fixture-temporary-password"}}},
		{name: "TemporaryPasswordRequest", value: TemporaryPasswordRequest{KeepKeys: true}},
		{name: "TemporaryPasswordResponse", value: TemporaryPasswordResponse{TemporaryPassword: "ABCD-EFGH-JKMN-PQRS", ExpiresAt: goldenLater}},
		{name: "DeleteRequest", request: true, value: DeleteRequest{Users: []Number{7, 9}, Keys: []Number{5}, Whole: true}},
		{name: "DeletedResponse", value: DeletedResponse{Users: []Number{7, 9}, Keys: []Number{5}}},
		{name: "OwnerRequest", request: true, value: OwnerRequest{Owner: true}},
		{name: "PendingCreateRequest", request: true, value: PendingCreateRequest{Attempt: goldenAttempt, Username: "alice_2@home"}},
		{name: "TokenRequest", request: true, value: TokenRequest{Token: "fixture-invite-token"}},
		{name: "SSORequest", request: true, value: SSORequest{Mode: account.SSONameForLinked}},
		{name: "InviteRequest", request: true, value: InviteRequest{Username: "carol@home", Rights: plainRights, Hours: 72, Deliver: account.DeliverMail}},

		{name: "StateResponse", value: StateResponse{
			SetupRequired: true, SetupTokenRequired: true, Restored: true, OwnerPasswordsOnly: true, SingleUser: true, PasswordLink: true, LoginTask: true, Passkeys: true, PasskeyLogin: true, OIDCProvider: "Authelia", OIDCUnreachable: "Zitadel", Secure: true,
			HTTPSRequired: []account.HTTPSFeature{account.HTTPSPasskeys, account.HTTPSOIDC}, HTTPSOrigin: "https://app.example.com",
			SSO: account.SSONameForLinked, TOTP: true, Registration: account.RegistrationNameApproval,
			PasswordLength: PasswordLengthView{Min: 15, Max: 128},
		}},
		{name: "Readiness", value: Readiness{
			Refusal:   &ReadinessRefusal{Code: access.CodeForbidden, Reason: account.ReasonOwnerNeedsBreakGlass},
			LockedOut: 3, MethodsMadeDormant: 5, MethodsRestored: 4, TemporaryPasswordsWithdrawn: 2,
		}},
		{name: "SignedInResponse", value: SignedInResponse{SessionID: "s1", User: goldenAccount()}},
		{name: "PasskeySignedInResponse", value: PasskeySignedInResponse{SessionID: "s1", User: goldenAccount(), CloneWarning: true}},
		{name: "PasskeySignedInResponse.noWarning", absent: "clone_warning", value: PasskeySignedInResponse{SessionID: "s1", User: goldenAccount()}},
		{name: "PasskeyStepOutcome", value: PasskeyStepOutcome{SignedIn: &PasskeySignedInResponse{SessionID: "s1", User: goldenAccount(), CloneWarning: true}}},
		{name: "PasskeyStepOutcome.pending", value: PasskeyStepOutcome{Pending: &Pending{
			Ticket: "fixture-ticket", Next: account.NextSetCredential, Methods: []PendingMethod{PendingPassword}, Recovered: true,
			ByLink: &PendingByLink{Username: "alice@home", APIKeys: 6, Invites: 1},
		}}},
		{name: "SignInOutcome", value: SignInOutcome{SignedIn: &SignedInResponse{SessionID: "s1", User: goldenAccount()}}},
		{name: "SignInOutcome.pending", value: SignInOutcome{Pending: &Pending{
			Ticket: "fixture-ticket", Next: account.NextEnrol, Methods: []PendingMethod{PendingTOTP, PendingPasskey, PendingRecoveryCode, PendingPassword}, Recovered: true,
			ByLink: &PendingByLink{Username: "alice@home", APIKeys: 6, Invites: 1},
		}}},
		{name: "SignInOutcome.credentialSet", value: SignInOutcome{CredentialSet: &CredentialSetResponse{RecoveryCode: "ABCD-EFGH-JKMN-PQRS"}}},
		{name: "EnrolmentOutcome", value: EnrolmentOutcome{SignedIn: &EnrolledResponse{SessionID: "s1", User: goldenAccount(), RecoveryCode: "ABCD-EFGH-JKMN-PQRS"}}},
		{name: "EnrolmentOutcome.waiting", value: EnrolmentOutcome{WaitingApproval: true, RecoveryCode: "ABCD-EFGH-JKMN-PQRS"}},
		{name: "EnrolmentOutcome.credentialSet", value: EnrolmentOutcome{CredentialSet: &CredentialSetResponse{RecoveryCode: "ABCD-EFGH-JKMN-PQRS"}}},
		{name: "RegistrationOutcome", value: RegistrationOutcome{SignedIn: &SignedInResponse{SessionID: "s1", User: goldenAccount()}}},
		{name: "RegistrationOutcome.pending", value: RegistrationOutcome{Pending: &Pending{
			Ticket: "fixture-ticket", Next: account.NextEnrol, Methods: []PendingMethod{PendingTOTP, PendingPasskey, PendingRecoveryCode, PendingPassword}, Recovered: true,
			ByLink: &PendingByLink{Username: "alice@home", APIKeys: 6, Invites: 1},
		}}},
		{name: "RegistrationOutcome.waiting", value: RegistrationOutcome{WaitingApproval: true}},
		{name: "RegisterPasswordRequest", value: RegisterPasswordRequest{Username: "alice@home", Password: "correct horse battery"}},
		{name: "RegisterPasskeyBeginRequest", value: RegisterPasskeyBeginRequest{Username: "alice@home"}},
		{name: "PendingTOTPBeginResponse", value: PendingTOTPBeginResponse{URI: "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=6&period=30", Text: "GEZDGNBVGY3TQOJQ"}},
		{name: "CeremonyResponse", value: CeremonyResponse{Ceremony: "c1", PublicKey: json.RawMessage(`{"rpId":"example.com","challenge":"Y2hhbGxlbmdl"}`)}},
		{name: "CeremonyResponse.creation", value: CeremonyResponse{Ceremony: "c1", PublicKey: json.RawMessage(`{"rp":{"name":"Example","id":"example.com"},"user":{"name":"alice","displayName":"Alice","id":"dTE"},"challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}]}`)}},
		{name: "TOTPBeginResponse", value: TOTPBeginResponse{URI: "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=6&period=30", Text: "GEZDGNBVGY3TQOJQ", Ticket: "fixture-ticket"}},
		{name: "RecoveryCodeIssuedResponse", value: RecoveryCodeIssuedResponse{RecoveryCode: "ABCD-EFGH-JKMN-PQRS"}},
		{name: "RecoveryCodeIssuedResponse.none", absent: "recovery_code", value: RecoveryCodeIssuedResponse{}},
		{name: "RecoveryCodeResponse", value: RecoveryCodeResponse{RecoveryCode: "ABCD-EFGH-JKMN-PQRS"}},
		{name: "OIDCStartResponse", value: OIDCStartResponse{URL: "https://idp.example.com/authorize?state=x"}},
		{name: "PendingLinkResponse", value: PendingLinkResponse{Attempt: goldenAttempt, Issuer: "https://idp.example.com", UsernameHint: "alice@example.com", CanCreate: true, SuggestedUsername: "alice+2@example.com", Fresh: true}},
		{name: "PendingLinkResponse.noCreate", absent: "suggested_username", value: PendingLinkResponse{Attempt: goldenAttempt, Issuer: "https://idp.example.com", UsernameHint: "alice@home"}},
		{name: "MeResponse", value: MeResponse{
			User: goldenAccount(), Methods: goldenMethods(), CanLinkOIDC: true, SSOOnly: true, Owner: true, SingleUser: true, Mail: true,
			AddressWaiting: &AddressWaitingView{Username: "alice@work.example", EndsAt: goldenLater, AgainAt: goldenTime, TriesLeft: 5, Failed: true},
			Session:        CurrentSessionView{ID: "s1", Method: access.MethodPasskey, AuthTime: goldenTime, StepUpTime: goldenLater, IdleDeadline: goldenTime, AbsoluteDeadline: goldenLater, TrustedDevice: true},
		}},
		{name: "SessionRenewedResponse", value: SessionRenewedResponse{Renewed: true, NextMS: 3_600_000}},
		{name: "PasskeyView", value: PasskeyView{
			ID: 2, Name: "laptop", RPID: testRPID, CreatedAt: goldenTime, LastUsedAt: goldenLater,
			BackupEligible: true, BackedUp: true, CloneWarning: true, Removable: true,
			Attachment: access.AttachmentCrossPlatform, Transports: []string{"usb", "nfc"},
		}},
		{name: "PasskeyRegisteredResponse", value: PasskeyRegisteredResponse{RecoveryCode: "ABCD-EFGH-JKMN-PQRS", Passkey: PasskeyView{
			ID: 2, Name: "laptop", RPID: testRPID, CreatedAt: goldenTime, LastUsedAt: goldenLater,
			BackupEligible: true, BackedUp: true, CloneWarning: true, Removable: true,
			Attachment: access.AttachmentCrossPlatform, Transports: []string{"usb", "nfc"},
		}}},
		{name: "PasskeyRegisteredResponse.none", absent: "recovery_code", value: PasskeyRegisteredResponse{Passkey: PasskeyView{
			ID: 2, Name: "laptop", RPID: testRPID, CreatedAt: goldenTime,
		}}},
		{name: "SessionView", value: SessionView{
			ID: "s1", Label: "laptop", UserAgent: "Firefox", LastIP: "192.0.2.1", Method: access.MethodPassword, Current: true,
			CreatedAt: goldenTime, LastActivity: goldenTime, AuthTime: goldenTime, StepUpTime: goldenLater, IdleDeadline: goldenLater, AbsoluteDeadline: goldenLater, TrustedDevice: true, BrowserID: "b1",
		}},
		{name: "BrowserView", value: BrowserView{ID: "b1", UserAgent: "Firefox", LastIP: "192.0.2.1", FirstUsed: goldenTime, LastUsed: goldenLater, SignedIn: true, Current: true}},
		{name: "ActivityView", value: ActivityView{
			Entries: []ActivityEntryView{{
				Seq: 42, At: goldenLater, OccurredAt: goldenTime, Kind: string(account.EventPasskeyAdded), By: account.BySelf, IP: "192.0.2.1",
				Label: "laptop", UserAgent: "Firefox", KeySuffix: "wxyz", Detail: "fixture-detail", FormerName: "old@example.com", Method: access.MethodPasskey,
				Added: []string{"read"}, Removed: []string{"write"}, SessionIDs: []string{"s1", "s2"}, KeyID: 5, PasskeyID: 2,
				BrowserID: "b1", NewBrowser: true,
			}},
			FailedTries: []FailedTriesView{{Method: access.MethodPassword, Count: 14, Locked: true, WaitUntil: goldenLater, LastAt: goldenTime}},
		}},
		{name: "KeyView", value: goldenKey()},
		{name: "KeyCreatedResponse", value: KeyCreatedResponse{Key: "fixture-api-key", Details: goldenKey()}},
		{name: "Right", value: account.Right{Name: "sign_in", Label: "Set up the sign-in", Allows: "Change how people sign in.", Warning: true, KeysOnly: true}},
		{name: "UserView", value: goldenUser()},
		{name: "TokenResponse", value: TokenResponse{ExpiresAt: goldenLater, Token: "fixture-token"}},
		{name: "TokenView", value: TokenView{
			Mail: account.InviteMailFailed,
			ID:   "0123456789abcdef0123456789abcdef", CreatedAt: goldenTime, ExpiresAt: goldenLater, Purpose: access.PurposeInvite, Rights: userRights, Username: "carol@home",
			IssuerLineage: []Number{3, 5}, IssuedByKey: 5, IssuedByUser: 3,
		}},
		{name: "PasskeyEndpointsResponse", value: PasskeyEndpointsResponse{
			Enroll: "https://app.example.com/account/passkeys/new", Manage: "https://app.example.com/account/passkeys",
			Capabilities: &PasskeyCapabilities{PubKeyCredParams: []CredentialParameter{{Type: "public-key", Alg: -7}, {Type: "public-key", Alg: -257}}},
		}},
		{name: "PasskeyEndpointsResponse.noCapabilities", absent: "capabilities", value: PasskeyEndpointsResponse{Manage: "https://app.example.com/account/passkeys"}},
		{name: "SecurityLogView", value: SecurityLogView{
			Entries: []LogEntryView{{
				Seq: 42, At: goldenLater, OccurredAt: goldenTime, Class: account.LogClassChange, Kind: string(account.EventPasskeyAdded),
				UserID: 7, IP: "192.0.2.1", SessionIDs: []string{"s1", "s2"}, KeyID: 5, PasskeyID: 2, BrowserID: "b1", NewBrowser: true,
				Method: access.MethodPasskey, Added: []string{"read"}, Removed: []string{"write"}, Detail: "fixture-detail", FormerName: "old@example.com", Username: "bob@example.com",
				SSOMode: account.SSONameOnly, PreviousSSOMode: account.SSONameAlongside,
				Actor: LogActorView{
					UserID: 7, SessionID: "s1", KeyID: 5, OutOfBand: "cli",
					Label: "laptop", UserAgent: "Firefox", KeySuffix: "wxyz", Username: "alice@example.com",
				},
			}},
			Classes: []LogClassView{
				{Class: account.LogClassChange, Count: 12, Evicted: 3},
				{Class: account.LogClassSession, Count: 40, Evicted: 9},
			},
		}},
	}
}

// fixtureBytes is f as it crosses the wire: a request as the client
// encodes it, a response as writeJSON writes every success body.
func fixtureBytes(t *testing.T, f *fixture) []byte {
	t.Helper()
	if f.request {
		b, err := json.Marshal(f.value)
		if err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		return append(b, '\n')
	}
	w := httptest.NewRecorder()
	writeJSON(w, http.StatusOK, f.value)
	return w.Body.Bytes()
}

// eventKindRows is every account.EventKind with its audience, in
// EventKinds order.
func eventKindRows() []map[string]string {
	kinds := account.EventKinds()
	rows := make([]map[string]string, len(kinds))
	for i, k := range kinds {
		rows[i] = map[string]string{"kind": string(k), "audience": string(account.EventAudience(k))}
	}
	return rows
}

// instantRows is the text Go's time.Time JSON writes for instants across
// every fraction length, offsets and RFC 3339's first and last years, each
// beside its Unix milliseconds truncated toward the earlier millisecond, the
// rule a reader of the wire answers.
func instantRows(t *testing.T) []map[string]any {
	t.Helper()
	east, west := time.FixedZone("", 5*3600+30*60), time.FixedZone("", -(23*3600+59*60))
	var at []time.Time
	for n := range 10 {
		frac := 123456789
		for range 9 - n {
			frac /= 10
		}
		for range 9 - n {
			frac *= 10
		}
		at = append(at, time.Date(2026, 11, 17, 10, 0, 5, frac, time.UTC))
	}
	at = append(at,
		time.Date(2026, 11, 17, 10, 0, 5, 100_000_000, east),
		time.Date(2026, 11, 17, 10, 0, 5, 0, west),
		time.Date(1969, 12, 31, 23, 59, 59, 999_900_000, time.UTC),
		time.Date(2024, 2, 29, 0, 0, 0, 0, time.UTC),
		time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(1, 1, 1, 0, 0, 0, 1, time.UTC),
		time.Date(9999, 12, 31, 23, 59, 59, 999_999_999, time.UTC),
	)
	rows := make([]map[string]any, len(at))
	for i, tm := range at {
		b, err := json.Marshal(tm)
		if err != nil {
			t.Fatalf("json.Marshal(%v): %v", tm, err)
		}
		var text string
		if err := json.Unmarshal(b, &text); err != nil {
			t.Fatalf("json.Unmarshal(%s): %v", b, err)
		}
		ms := tm.UnixMilli()
		if tm.Before(time.UnixMilli(ms)) {
			ms--
		}
		rows[i] = map[string]any{"text": text, "unix_ms": ms}
	}
	return rows
}

func indexedJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent: %v", err)
	}
	return append(b, '\n')
}

// goldenPrefix and goldenOIDCPrefix are the prefixes TestGoldenWire mounts
// its routes under; neither starts the other, so routes.json can put its
// placeholder back on each path.
const (
	goldenPrefix     = "/p"
	goldenOIDCPrefix = "/o"
)

// wireRoute is one row of routes.json: a route's Descriptor as the
// TypeScript client calls it, its path under {prefix} or {oidcPrefix}.
type wireRoute struct {
	Request      *string      `json:"request"`
	Response     *string      `json:"response"`
	Query        *string      `json:"query"`
	Name         string       `json:"name"`
	Method       string       `json:"method"`
	Path         string       `json:"path"`
	Kind         Kind         `json:"kind"`
	Class        Class        `json:"class"`
	Right        string       `json:"right"`
	Resend       ResendClass  `json:"resend"`
	Doc          string       `json:"doc"`
	Params       []wireParam  `json:"params"`
	Markers      []wireMarker `json:"markers"`
	Codes        []wireAnswer `json:"codes"`
	ReqHeaders   []string     `json:"request_headers"`
	ResHeaders   []string     `json:"response_headers"`
	Status       int          `json:"status"`
	Array        bool         `json:"array"`
	PersonOnly   bool         `json:"person_only"`
	PlainHTTP    bool         `json:"plain_http"`
	FullSignIn   bool         `json:"full_sign_in"`
	TrustsDevice bool         `json:"trusts_device"`
	Passive      bool         `json:"passive"`
	WellKnown    bool         `json:"well_known"`
}

type wireParam struct {
	Name string    `json:"name"`
	Type ParamType `json:"type"`
}

type wireMarker struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

// wireAnswer is one of a route's codes; a reason of "" is the answer with
// none.
type wireAnswer struct {
	Code    errcode.Code `json:"code"`
	Reasons []string     `json:"reasons"`
	Open    bool         `json:"open"`
}

// wireField is one JSON key of a wire type in types.json; Optional is a
// key the encoder may leave out (omitempty, omitzero) or send as null (a
// pointer). Values are the constants of a field whose type is a named
// string type with constants, and Open says the type also takes values
// outside them; Fields are the keys of a struct-typed field, or of each
// element of a struct list.
type wireField struct {
	Name     string      `json:"name"`
	Values   []string    `json:"values,omitempty"`
	Fields   []wireField `json:"fields,omitempty"`
	Optional bool        `json:"optional,omitempty"`
	Open     bool        `json:"open,omitempty"`
	// Arm names the arm of a union type a field belongs to, the union's doc
	// comment carrying unionDoc: exactly one arm's fields are present.
	Arm string `json:"arm,omitempty"`
}

func wireTypeName(typ reflect.Type) *string {
	if typ == nil {
		return nil
	}
	name := typ.Name()
	return &name
}

func wireRoutes(t *testing.T, routes []Route) []wireRoute {
	t.Helper()
	out := make([]wireRoute, 0, len(routes))
	for _, rt := range routes {
		path, ok := strings.CutPrefix(rt.Path, goldenOIDCPrefix+"/")
		switch {
		case ok:
			path = "{oidcPrefix}/" + path
		case rt.WellKnown:
			path = rt.Path
		default:
			if path, ok = strings.CutPrefix(rt.Path, goldenPrefix+"/"); !ok {
				t.Fatalf("%s: path %s under neither prefix", rt.Name, rt.Path)
			}
			path = "{prefix}/" + path
		}
		row := wireRoute{
			Name: rt.Name, Method: rt.Method, Path: path, Kind: rt.Kind,
			Request: wireTypeName(rt.Request), Response: wireTypeName(rt.Response), Query: wireTypeName(rt.Query), Array: rt.Array, Doc: rt.Doc,
			Class: rt.Class, Right: rt.Right, Resend: rt.Resend, PersonOnly: rt.PersonOnly, PlainHTTP: rt.PlainHTTP,
			FullSignIn: rt.FullSignIn, TrustsDevice: rt.TrustsDevice, Passive: rt.Passive, WellKnown: rt.WellKnown,
			Params: []wireParam{}, Markers: []wireMarker{}, Codes: make([]wireAnswer, len(rt.Answers)),
			Status: rt.Status, ReqHeaders: append([]string{}, rt.RequestHeaders...), ResHeaders: append([]string{}, rt.ResponseHeaders...),
		}
		for _, p := range rt.Params {
			row.Params = append(row.Params, wireParam(p))
		}
		for _, m := range rt.Markers {
			row.Markers = append(row.Markers, wireMarker(m))
		}
		for i, a := range rt.Answers {
			row.Codes[i] = wireAnswer{Code: a.Code, Reasons: append([]string{}, a.Reasons...), Open: a.Open}
		}
		out = append(out, row)
	}
	return out
}

func wireFields(t *testing.T, typ reflect.Type) []wireField {
	t.Helper()
	union := isUnion(t, typ)
	var out []wireField
	for f := range typ.Fields() {
		if !f.IsExported() {
			continue
		}
		if f.Anonymous {
			t.Fatalf("%s embeds %s; types.json lists no promoted keys", typ.Name(), f.Name)
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" && opts == "" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		optional := f.Type.Kind() == reflect.Pointer || slices.Contains(strings.Split(opts, ","), "omitempty") || slices.Contains(strings.Split(opts, ","), "omitzero")
		row := wireField{Name: name, Optional: optional}
		if union {
			row.Arm = armOf(t, typ, &f, name, optional)
		}
		elem := f.Type
		for elem.Kind() == reflect.Pointer || elem.Kind() == reflect.Slice {
			elem = elem.Elem()
		}
		switch {
		case elem.Kind() == reflect.String && elem.Name() != "string":
			row.Values, row.Open = enumValues(t, elem)
		case elem.Kind() == reflect.Struct && elem != reflect.TypeFor[time.Time]():
			row.Fields = wireFields(t, elem)
		}
		out = append(out, row)
	}
	return out
}

// openDoc is the phrase a type's doc comment carries when the type takes
// values outside its constants (types.go's Method, Role, TokenPurpose).
const openDoc = "are app-defined"

// unionDoc is the phrase a struct's doc comment carries when it is a union
// of arms: each pointer field is an arm, its key its name, as in
// SignInOutcome, fields sharing an arm tag are one arm, as in
// SecondFactorProof, and a field that is neither goes beside every arm, as
// in FactorRemovalRequest.
const unionDoc = "exactly one arm is set"

// armOf is the arm union field f, keyed name, belongs to: its arm tag, for
// a pointer its own key, and "" for a field beside every arm. An arm field
// is optional.
func armOf(t *testing.T, typ reflect.Type, f *reflect.StructField, name string, optional bool) string {
	t.Helper()
	arm := f.Tag.Get("arm")
	switch {
	case arm == "" && f.Type.Kind() != reflect.Pointer:
		return ""
	case arm == "":
		arm = name
	case !optional:
		t.Fatalf("%s.%s is an arm field the encoder always sends", typ.Name(), f.Name)
	}
	return arm
}

// isUnion reports whether typ's doc comment carries unionDoc.
func isUnion(t *testing.T, typ reflect.Type) bool {
	t.Helper()
	if typ.Kind() != reflect.Struct || typ.PkgPath() == "" || !strings.HasPrefix(typ.PkgPath(), "github.com/cplieger/access") {
		return false
	}
	_, _, docText := typeDoc(t, typ)
	return strings.Contains(docText, unionDoc)
}

// typeDoc parses the non-test files of the package declaring typ and
// returns its declarations and typ's doc comment, one line.
func typeDoc(t *testing.T, typ reflect.Type) (*token.FileSet, []*ast.GenDecl, string) {
	t.Helper()
	const module = "github.com/cplieger/access"
	rel, ok := strings.CutPrefix(typ.PkgPath(), module)
	if !ok {
		t.Fatalf("%v is declared outside %s", typ, module)
	}
	names, err := filepath.Glob(filepath.Join("..", filepath.FromSlash(rel), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	var decls []*ast.GenDecl
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok {
				decls = append(decls, g)
			}
		}
	}
	pkg, err := doc.NewFromFiles(fset, files, typ.PkgPath(), doc.PreserveAST)
	if err != nil {
		t.Fatal(err)
	}
	for _, dt := range pkg.Types {
		if dt.Name == typ.Name() {
			return fset, decls, strings.Join(strings.Fields(dt.Doc), " ")
		}
	}
	t.Fatalf("%v has no type declaration in %s", typ, rel)
	return nil, nil, ""
}

// enumValues is the values of typ's constants, read from the non-test files
// of the package that declares it, in declaration order, and whether typ's
// doc comment says values outside them are app-defined; nil for a named
// string type with no constants, which holds any string.
// An errcode.Code is one of access.Codes.
func enumValues(t *testing.T, typ reflect.Type) (values []string, open bool) {
	t.Helper()
	if typ == reflect.TypeFor[errcode.Code]() {
		for _, c := range access.Codes() {
			values = append(values, string(c))
		}
		return values, false
	}
	fset, decls, docText := typeDoc(t, typ)
	for _, g := range decls {
		if g.Tok == token.CONST {
			values = append(values, typedConsts(t, fset, g, typ.Name())...)
		}
	}
	if len(values) == 0 {
		return nil, false
	}
	return values, strings.Contains(docText, openDoc)
}

// typedConsts is the values of g's constants of type typeName. A spec with
// neither type nor values repeats the previous spec's (the Go spec's
// implicit repetition), so its names are typeName's constants too.
func typedConsts(t *testing.T, fset *token.FileSet, g *ast.GenDecl, typeName string) []string {
	t.Helper()
	var typ ast.Expr
	var exprs []ast.Expr
	var out []string
	for _, s := range g.Specs {
		spec := s.(*ast.ValueSpec)
		if spec.Type != nil || len(spec.Values) > 0 {
			typ, exprs = spec.Type, spec.Values
		}
		if id, ok := typ.(*ast.Ident); !ok || id.Name != typeName {
			continue
		}
		for i, name := range spec.Names {
			if i >= len(exprs) {
				t.Fatalf("%s: %s has no value", fset.Position(name.Pos()), name.Name)
			}
			lit, ok := exprs[i].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				t.Fatalf("%s: a %s constant that is not a string literal", fset.Position(name.Pos()), typeName)
			}
			v, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
	}
	return out
}

// errorEnvelope is an error body as docs/configuration.md's ErrorWriter
// writes it.
type errorEnvelope struct {
	Code   errcode.Code       `json:"code"`
	Detail string             `json:"detail"`
	Reason string             `json:"reason,omitempty"`
	Fields []access.FieldView `json:"fields,omitempty"`
}

// errorEnvelopes are the refusals of a body, a body's fields and a query,
// each answered by the route's own decode and mapping.
func errorEnvelopes(t *testing.T) map[string]errorEnvelope {
	t.Helper()
	spec := func(name string) *routeSpec {
		for i := range specs {
			if specs[i].name == name {
				return &specs[i]
			}
		}
		t.Fatalf("no route %s", name)
		return nil
	}
	envelope := func(route string, err error) errorEnvelope {
		e, ok := classify(err, ceremonyNone)
		if !ok {
			t.Fatalf("%s: %v is unmapped", route, err)
		}
		return errorEnvelope{Code: e.Code, Detail: e.Detail, Reason: e.Reason, Fields: access.FieldViews(fieldsOf(err, spec(route)))}
	}
	_, badBody := decodeBody[LoginRequest](t, "application/json", `{"username":"a","username":"b","password":"p"}`)
	_, invalid := decodeBody[LoginRequest](t, "application/json", `{"username":7,"admin":true}`)
	query := httptest.NewRequest(http.MethodGet, "/?user=1&user=2", http.NoBody)
	_, badQuery := decodeQuery(spec("authAdminSecurityLog"), query)
	return map[string]errorEnvelope{
		"ErrorEnvelope.json":         envelope("authLoginPassword", badBody),
		"ErrorEnvelope.invalid.json": envelope("authLoginPassword", invalid),
		"ErrorEnvelope.range.json":   envelope("authKeyCreate", &account.TextError{Field: account.TextFieldLabel, Reason: account.ReasonTooLong, MaxRunes: 128}),
		"ErrorEnvelope.query.json":   envelope("authAdminSecurityLog", badQuery),
	}
}

// wireFiles is every file TestGoldenWire owns, by file name.
func wireFiles(t *testing.T, routes []Route) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, f := range fixtures() {
		out[f.name+".json"] = fixtureBytes(t, &f)
	}
	var types []string
	fields := map[string][]wireField{}
	queries := map[string][]string{}
	for _, rt := range routes {
		for _, typ := range []reflect.Type{rt.Request, rt.Response} {
			if typ == nil || slices.Contains(types, typ.Name()) {
				continue
			}
			types = append(types, typ.Name())
			if !opaque(typ) {
				fields[typ.Name()] = wireFields(t, typ)
			}
		}
		if rt.Query != nil {
			var keys []string
			for f := range rt.Query.Fields() {
				key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				keys = append(keys, key)
			}
			slices.Sort(keys)
			queries[rt.Name] = keys
		}
	}
	slices.Sort(types)
	for name, env := range errorEnvelopes(t) {
		out[name] = indexedJSON(t, env)
	}
	out["index.json"] = indexedJSON(t, types)
	out["queries.json"] = indexedJSON(t, queries)
	out["codes.json"] = indexedJSON(t, access.Codes())
	out["reasons.json"] = indexedJSON(t, Reasons())
	out["auditkinds.json"] = indexedJSON(t, AuditKinds())
	out["eventkinds.json"] = indexedJSON(t, eventKindRows())
	out["instants.json"] = indexedJSON(t, instantRows(t))
	out["routes.json"] = indexedJSON(t, wireRoutes(t, routes))
	out["types.json"] = indexedJSON(t, fields)
	return out
}

func TestGoldenWire(t *testing.T) {
	if _, err := os.Stat("../web/go.mod"); errors.Is(err, fs.ErrNotExist) {
		t.Skip("no web/ beside the module: a module-cache run")
	}
	routes := newEnv(t, envOptions{handler: func(c *Config) { c.Prefix, c.OIDCPrefix = goldenPrefix, goldenOIDCPrefix }}).h.Routes()
	want := wireFiles(t, routes)
	engine := engineFiles(routes)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		writeWireDir(t, want, engine)
	}
	t.Run("files", func(t *testing.T) {
		entries, err := os.ReadDir(wireDir)
		if err != nil {
			t.Fatalf("read %s: %v; run %s", wireDir, err, regenerateGolden)
		}
		for _, e := range entries {
			if _, ok := want[e.Name()]; !ok && !engine[e.Name()] {
				t.Errorf("%s/%s is no fixture this test writes; run %s", wireDir, e.Name(), regenerateGolden)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(want)) {
			got, err := os.ReadFile(filepath.Join(wireDir, name))
			if err != nil {
				t.Errorf("%s: %v; run %s", name, err, regenerateGolden)
				continue
			}
			if !bytes.Equal(got, want[name]) {
				t.Errorf("%s differs from what the Go types write; run %s and check web/src/wire.node.test.ts", name, regenerateGolden)
			}
		}
	})
	t.Run("every_descriptor_type_has_a_fixture", func(t *testing.T) {
		for _, rt := range routes {
			for _, typ := range []reflect.Type{rt.Request, rt.Response} {
				switch {
				case typ == nil:
				case opaque(typ):
					if _, err := os.Stat(filepath.Join(wireDir, typ.Name()+".json")); err != nil {
						t.Errorf("%s: no fixture of %v from its package's golden: %v", rt.Name, typ, err)
					}
				case !slices.ContainsFunc(fixtures(), func(f fixture) bool { return f.name == typ.Name() && reflect.TypeOf(f.value) == typ }):
					t.Errorf("%s: no fixture of %v", rt.Name, typ)
				}
			}
		}
	})
	t.Run("routes_json_lists_every_route", func(t *testing.T) {
		var rows []wireRoute
		readWire(t, "routes.json", &rows)
		if len(rows) != len(routes) {
			t.Errorf("routes.json has %d rows, Routes() %d", len(rows), len(routes))
		}
		for i, rt := range routes {
			if i >= len(rows) {
				break
			}
			row := rows[i]
			path := strings.NewReplacer("{oidcPrefix}", goldenOIDCPrefix, "{prefix}", goldenPrefix).Replace(row.Path)
			if row.Name != rt.Name || row.Method != rt.Method || path != rt.Path || row.Kind != rt.Kind || row.Array != rt.Array || row.Doc != rt.Doc ||
				!sameTypeName(row.Request, rt.Request) || !sameTypeName(row.Response, rt.Response) || !sameTypeName(row.Query, rt.Query) ||
				row.Class != rt.Class || row.Right != rt.Right || row.Resend != rt.Resend || row.PersonOnly != rt.PersonOnly || row.PlainHTTP != rt.PlainHTTP ||
				row.FullSignIn != rt.FullSignIn || row.Passive != rt.Passive || row.WellKnown != rt.WellKnown || len(row.Codes) != len(rt.Codes) || len(row.Params) != len(rt.Params) || len(row.Markers) != len(rt.Markers) ||
				row.Status != rt.Status || !slices.Equal(row.ReqHeaders, rt.RequestHeaders) || !slices.Equal(row.ResHeaders, rt.ResponseHeaders) {
				t.Errorf("routes.json row %d = %+v, want route %s %s %s", i, row, rt.Name, rt.Method, rt.Path)
				continue
			}
			for j, a := range rt.Answers {
				if got := row.Codes[j]; got.Code != a.Code || got.Open != a.Open || !slices.Equal(got.Reasons, a.Reasons) {
					t.Errorf("routes.json %s code %d = %+v, want %+v", rt.Name, j, got, a)
				}
			}
		}
	})
	t.Run("types_json_lists_every_key", func(t *testing.T) {
		var types map[string][]wireField
		readWire(t, "types.json", &types)
		for _, f := range fixtures() {
			if f.absent != "" {
				continue
			}
			typ := reflect.TypeOf(f.value)
			rows, ok := types[typ.Name()]
			if !ok {
				t.Errorf("types.json lacks %s", typ.Name())
				continue
			}
			full := jsonKeys(t, fixtureBytes(t, &f))
			zero := jsonKeys(t, fixtureBytes(t, &fixture{value: reflect.Zero(typ).Interface(), request: f.request}))
			listed := map[string]bool{}
			for _, row := range rows {
				listed[row.Name] = true
				raw, sent := zero[row.Name]
				if row.Optional != (!sent || string(raw) == "null" && typ.Field(fieldIndex(t, typ, row.Name)).Type.Kind() == reflect.Pointer) {
					t.Errorf("%s.%s optional %t, but its zero value encodes as %q", typ.Name(), row.Name, row.Optional, raw)
				}
			}
			for key := range full {
				if !listed[key] {
					t.Errorf("types.json lacks %s.%s", typ.Name(), key)
				}
			}
			if isUnion(t, typ) {
				continue
			}
			if len(rows) != len(full) {
				t.Errorf("types.json lists %d keys of %s, its fixture sends %d", len(rows), typ.Name(), len(full))
			}
		}
	})
	t.Run("a_fixture_per_arm", func(t *testing.T) {
		arms := map[string]map[string]bool{}
		for _, f := range fixtures() {
			typ := reflect.TypeOf(f.value)
			if !isUnion(t, typ) {
				continue
			}
			if arms[typ.Name()] == nil {
				arms[typ.Name()] = map[string]bool{}
			}
			for key := range jsonKeys(t, fixtureBytes(t, &f)) {
				arms[typ.Name()][key] = true
			}
		}
		for name, seen := range arms {
			for _, f := range wireFields(t, fieldsType(t, name)) {
				if !seen[f.Name] {
					t.Errorf("no fixture of union %s sets its arm %s", name, f.Name)
				}
			}
		}
	})
	for _, f := range fixtures() {
		t.Run(f.name, func(t *testing.T) { checkFixture(t, &f) })
	}
}

func readWire(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(wireDir, name))
	if err != nil {
		t.Fatalf("%v; run %s", err, regenerateGolden)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func sameTypeName(name *string, typ reflect.Type) bool {
	if typ == nil || name == nil {
		return typ == nil && name == nil
	}
	return *name == typ.Name()
}

func jsonKeys(t *testing.T, b []byte) map[string]json.RawMessage {
	t.Helper()
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, &keys); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return keys
}

// fieldIndex is the index of typ's field whose JSON key is key.
func fieldIndex(t *testing.T, typ reflect.Type, key string) int {
	t.Helper()
	for i := range typ.NumField() {
		if name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ","); name == key {
			return i
		}
	}
	t.Fatalf("%s has no field %s", typ.Name(), key)
	return -1
}

// writeWireDir makes wireDir hold exactly files and the engine's own.
func writeWireDir(t *testing.T, files map[string][]byte, engine map[string]bool) {
	t.Helper()
	if err := os.MkdirAll(wireDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	entries, err := os.ReadDir(wireDir)
	if err != nil {
		t.Fatalf("read %s: %v", wireDir, err)
	}
	for _, e := range entries {
		if _, ok := files[e.Name()]; !ok && !engine[e.Name()] {
			if err := os.Remove(filepath.Join(wireDir, e.Name())); err != nil {
				t.Fatalf("remove stale %s: %v", e.Name(), err)
			}
		}
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(wireDir, name), b, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

// checkFixture decodes f's wire bytes strictly back into its type: a
// request equals the value that wrote it, a variant lacks its absent key,
// and every main fixture sets every field, so no omitempty key is missing
// from the file.
func checkFixture(t *testing.T, f *fixture) {
	t.Helper()
	b := fixtureBytes(t, f)
	typ := reflect.TypeOf(f.value)
	got := reflect.New(typ)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(got.Interface()); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	if f.request && !reflect.DeepEqual(got.Elem().Interface(), f.value) {
		t.Errorf("decodes to %+v, want %+v", got.Elem().Interface(), f.value)
	}
	if f.absent != "" {
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(b, &keys); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if _, ok := keys[f.absent]; ok {
			t.Errorf("%s present in %s", f.absent, b)
		}
		return
	}
	if isUnion(t, typ) {
		checkArm(t, got.Elem())
		return
	}
	for _, path := range zeroFields(got.Elem(), typ.Name()) {
		t.Errorf("%s is zero in the fixture", path)
	}
}

// fieldsType is the fixture type named name.
func fieldsType(t *testing.T, name string) reflect.Type {
	t.Helper()
	for _, f := range fixtures() {
		if typ := reflect.TypeOf(f.value); typ.Name() == name {
			return typ
		}
	}
	t.Fatalf("no fixture of %s", name)
	return nil
}

// checkArm requires union value v to set exactly one arm, and every field
// of that arm and every field beside the arms.
func checkArm(t *testing.T, v reflect.Value) {
	t.Helper()
	typ := v.Type()
	fields := map[string][]int{} // an arm: its fields
	var set []string
	for i := range v.NumField() {
		sf := typ.Field(i)
		name, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
		arm := armOf(t, typ, &sf, name, true)
		fields[arm] = append(fields[arm], i)
		if arm != "" && !v.Field(i).IsZero() && !slices.Contains(set, arm) {
			set = append(set, arm)
		}
	}
	if len(set) != 1 {
		t.Errorf("%s sets arms %v, want exactly one", typ.Name(), set)
		return
	}
	for _, i := range append(fields[set[0]], fields[""]...) {
		f := v.Field(i)
		if f.Kind() == reflect.Pointer {
			f = f.Elem()
		}
		for _, path := range zeroFields(f, typ.Name()+"."+typ.Field(i).Name) {
			t.Errorf("%s is zero in the fixture", path)
		}
	}
}

// zeroFields names every exported field under v left at its zero value.
func zeroFields(v reflect.Value, path string) []string {
	if v.Type() == reflect.TypeFor[time.Time]() || v.Type() == reflect.TypeFor[json.RawMessage]() {
		if v.IsZero() {
			return []string{path}
		}
		return nil
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return []string{path}
		}
		return zeroFields(v.Elem(), path)
	case reflect.Slice:
		if v.Len() == 0 {
			return []string{path}
		}
		// A field is set when any element sets it: two elements show both
		// values of a bool.
		out := zeroFields(v.Index(0), path+"[]")
		for i := range v.Len() {
			zero := zeroFields(v.Index(i), path+"[]")
			out = slices.DeleteFunc(out, func(p string) bool { return !slices.Contains(zero, p) })
		}
		return out
	case reflect.Struct:
		var out []string
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() {
				out = append(out, zeroFields(v.Field(i), path+"."+f.Name)...)
			}
		}
		return out
	default:
		if v.IsZero() {
			return []string{path}
		}
		return nil
	}
}

// Method and TokenPurpose take app-defined values (types.go), so
// types.json must mark them open or the TypeScript client refuses a server's
// real answer.
func TestGoldenWireOpenEnums(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[access.Method](), reflect.TypeFor[access.TokenPurpose]()} {
		t.Run(typ.Name(), func(t *testing.T) {
			values, open := enumValues(t, typ)
			if len(values) == 0 || !open {
				t.Errorf("enumValues(%v) = %q, open %t; want its constants, open (its doc comment must say values outside them %s)", typ, values, open, openDoc)
			}
		})
	}
}

func TestTypedConstsImplicitRepetition(t *testing.T) {
	const src = `package p
const (
	A M = "a"
	B
	C, D M = "c", "d"
	E, F
	G = "untyped"
	H
)`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	got := typedConsts(t, fset, f.Decls[0].(*ast.GenDecl), "M")
	if want := []string{"a", "a", "c", "d", "c", "d"}; !slices.Equal(got, want) {
		t.Errorf("typedConsts = %q, want %q", got, want)
	}
}
