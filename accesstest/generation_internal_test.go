package accesstest

import (
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// Account rule 29 restores a store from a copy that later writes to either
// never reach: a byte written into a slice the source holds, in any record
// type, leaves the restored store's records as they were.
func TestMemStoreRestoreSharesNoSlice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	from := NewMemStore()
	check := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	u := &access.User{Username: "alice", Role: access.RoleUser, Enabled: true, WebAuthnHandle: []byte{1, 2, 3, 4}}
	check("CreateUser", from.CreateUser(ctx, u))
	k := &access.Key{UserID: u.ID, KeyHash: access.NewHash("key-hash"), Scopes: []string{"read"}}
	check("CreateAPIKey", from.CreateAPIKey(ctx, k))
	pk := &access.PasskeyCredential{UserID: u.ID, CredentialID: []byte{1}, PublicKey: []byte{2}, AAGUID: []byte{3}}
	check("CreatePasskey", from.CreatePasskey(ctx, pk))
	a := &access.KeyAttribution{UserID: u.ID, KeyLineage: []int64{k.ID}}
	check("CreateKeyAttribution", from.CreateKeyAttribution(ctx, a))
	e := &account.LogEntry{Class: account.LogClassChange, Event: account.Event{Kind: account.EventSignedIn, UserID: u.ID, SessionIDs: []string{"s1"}}}
	check("AppendLog", from.AppendLog(ctx, e))
	to := NewMemStore()
	to.Restore(from)

	src := from.snap.Load()
	src.users[u.ID].WebAuthnHandle[0] = 9
	src.keys[k.ID].Scopes[0] = "write"
	src.keys[k.ID].LineageIDs[0] = 99
	src.passkeys[pk.ID].CredentialID[0] = 9
	src.passkeys[pk.ID].PublicKey[0] = 9
	src.passkeys[pk.ID].AAGUID[0] = 9
	src.attributions[0].KeyLineage[0] = 99
	src.log[account.LogClassChange].entries[0].Event.SessionIDs[0] = "s9"

	dst := to.snap.Load()
	for what, same := range map[string]bool{
		"the WebAuthn handle":   slices.Equal(dst.users[u.ID].WebAuthnHandle, []byte{1, 2, 3, 4}),
		"a key's Scopes":        slices.Equal(dst.keys[k.ID].Scopes, []string{"read"}),
		"a key's LineageIDs":    slices.Equal(dst.keys[k.ID].LineageIDs, []int64{k.ID}),
		"a passkey's ID":        slices.Equal(dst.passkeys[pk.ID].CredentialID, []byte{1}),
		"a passkey's key":       slices.Equal(dst.passkeys[pk.ID].PublicKey, []byte{2}),
		"a passkey's AAGUID":    slices.Equal(dst.passkeys[pk.ID].AAGUID, []byte{3}),
		"an attribution's path": slices.Equal(dst.attributions[0].KeyLineage, []int64{k.ID}),
		"an entry's sessions":   slices.Equal(dst.log[account.LogClassChange].entries[0].Event.SessionIDs, []string{"s1"}),
	} {
		if !same {
			t.Errorf("a byte written into the source's %s reached the restored store", what)
		}
	}
}
