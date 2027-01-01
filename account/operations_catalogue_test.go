package account_test

import (
	"reflect"
	"testing"

	"github.com/cplieger/access/account"
)

// notOperations are *account.Service's exported methods that operations()
// does not list, each with why it is not an operation. A method listed here
// is in no test that ranges over operations(), so its reason must be true
// and its behaviour tested on its own.
var notOperations = map[string]string{
	"Authenticator":           "accessor of Config.Authenticator",
	"Origins":                 "a read of the Rules' origins for the cross-origin check; reads no store and asks no Policy (TestServiceOrigins)",
	"RequireKeyRight":         "principal guard for accesshttp's key_right class; reads no store",
	"RequireRecentOrKeyRight": "principal guard for accesshttp's recent_or_key_right class; reads no store",
	"RequireRecentAuth":       "principal guard for accesshttp's recent_auth class; reads no store",
	"RequireRecentFullAuth":   "principal guard for an app's own handler; reads no store",
	"SignInTask":              "makes a task for a password sign-in; reads no store and asks no Policy (TestATaskNeedsHTTPS)",
	"Shutdown":                "lifecycle: the call every operation's ErrServiceClosed answers to",
	"AppendLog":               "appends through the caller's Tx inside the app's own transaction, asks no Policy and reads no Rules (TestAppendLog)",
	"Owner":                   "a single-user read of the store's owner, asking no Policy (TestServiceOwner)",
	"FindUser":                "a read of one user for the server's commands, asking no Policy, refused to every other actor (TestFindUser)",
	"CountingRights":          "a comparison of a key and its user with the app's list; reads no store (TestRetiredRightCountsForNobody)",
	"CheckRules":              "validates a Rules value, reading stored state through the caller's Tx and asking no Policy (TestCheckRules, TestCheckRulesInCallersTx)",
	"MethodReadiness":         "answers each sign-in method's readiness from the Rules and wiring alone; reads no store and asks no Policy (TestReadinessCauses)",
	"ProviderSilence":         "counts the people the provider says nothing about, asking no Policy (accesswire's TestConditions)",
	"SecondFactorOff":         "answers the stored FactorOff with the last person's name, asking no Policy (TestSecondFactorOff)",
	"RelyingParty":            "answers the passkey relying party from the Rules and wiring alone; reads no store and asks no Policy (TestRelyingPartyRead)",
	"CheckSecondFactorReady":  "a read of the principal's own factors through the caller's Tx, asking no Policy, whose every refusal but a plain request's is ErrEnableWithoutSecondFactor (TestCheckSecondFactorReady)",
	"UsableMethods":           "reads through the caller's Tx inside the app's own transaction, whose store errors are the app's (TestUsableMethodsRefusals)",
	"RequireRightIn":          "asks again who saves, through the caller's Tx inside the app's own transaction, asking no Policy (TestRequireRightIn)",
	"RulesImpact":             "counts through the caller's Tx what a save of rules takes, asking no Policy (TestRulesImpact)",
	"BreakGlass":              "reads through the caller's Tx inside the app's own transaction, asking no Policy, whose store errors are the app's (TestBreakGlassReportsOwners)",
	"AdmitSetup":              "verifies the setup token in a View while nobody has set the app up, spending nothing, taking no Actor and asking no Policy (TestAdmitSetup)",
	"CheckSetupToken":         "verifies the setup token in a View, spending nothing, taking no Actor and asking no Policy (TestCheckSetupTokenSpendsNothing)",
	"CheckSetupTokenTx":       "verifies the setup token through the caller's Tx, spending nothing, taking no Actor and asking no Policy (TestCheckSetupTokenSpendsNothing)",
	"ForgotPassword":          "answers before it reads the store, taking no Actor and asking no Policy (TestWhoGetsNoLink, TestAskingAfterShutdown)",
	"Rights":                  "accessor of Config.Rights, filled in",
	"OwnerCodes":              "accessor of Config.FirstOwner's codes",
	"OnePerson":               "accessor of the Policy's SingleUser as New read it",
	"KeyLive":                 "reads one key and its user through the caller's Tx, taking no Actor and asking no Policy, whose store errors are the app's (TestKeyLive)",
	"AdmitsSecurityLog":       "the SecurityLog admission alone; reads no store (TestAdmitsSecurityLog)",
	"EndPendingOIDC":          "clears the pending and flow cookies on the caller's response; reads no store, asks no Policy and refuses nothing (TestPendingLinkSession, TestEndPendingOIDCUnwired)",
}

func TestOperationsCatalogueCoversService(t *testing.T) {
	st := reflect.TypeFor[*account.Service]()
	methods := make(map[string]bool, st.NumMethod())
	for m := range st.Methods() {
		methods[m.Name] = true
	}
	rows := map[string]bool{}
	for _, op := range operations() {
		if rows[op.name] {
			t.Errorf("catalogue row %s is listed twice", op.name)
		}
		rows[op.name] = true
		if !methods[op.name] {
			t.Errorf("catalogue row %s names no exported *account.Service method", op.name)
		}
	}
	for name := range methods {
		_, skipped := notOperations[name]
		switch {
		case rows[name] && skipped:
			t.Errorf("%s is both a catalogue row and in notOperations", name)
		case !rows[name] && !skipped:
			t.Errorf("exported method %s is neither a catalogue row nor in notOperations", name)
		}
	}
	for name := range notOperations {
		if !methods[name] {
			t.Errorf("notOperations entry %s names no exported *account.Service method", name)
		}
	}
}
