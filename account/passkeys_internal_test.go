package account

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// heldRows is a Tx whose only read is a user's stored passkeys, those of
// the relying party asked for (rule 30).
type heldRows struct {
	Tx
	rows []access.PasskeyCredential
}

func (h heldRows) PasskeysByUserID(_ context.Context, _ int64, rpID string) ([]access.PasskeyCredential, error) {
	return slices.DeleteFunc(slices.Clone(h.rows), func(pk access.PasskeyCredential) bool { return pk.RPID != rpID }), nil
}

// WebAuthn Level 3 §7.2: the assertion verified against one credential
// record, its public key under one relying party's ID, and only that record
// still stored proves anything when its write commits.
func TestAssertedIn(t *testing.T) {
	t.Parallel()
	const rpID = "example.com"
	stored := access.PasskeyCredential{ID: 7, UserID: 42, RPID: rpID, CredentialID: []byte("credential"), PublicKey: []byte("key")}
	a := &wiring.PasskeyAssertion{User: &access.User{ID: 42}, RecordID: 7, CredentialID: []byte("credential"), PublicKey: []byte("key")}
	for _, c := range []struct {
		edit func(pk *access.PasskeyCredential)
		name string
		live bool
	}{
		{name: "the verified record", edit: func(*access.PasskeyCredential) {}, live: true},
		{name: "another record ID", edit: func(pk *access.PasskeyCredential) { pk.ID = 8 }},
		{name: "another relying party's ID", edit: func(pk *access.PasskeyCredential) { pk.RPID = "other.example" }},
		{name: "another credential ID", edit: func(pk *access.PasskeyCredential) { pk.CredentialID = []byte("other") }},
		{name: "another public key", edit: func(pk *access.PasskeyCredential) { pk.PublicKey = []byte("replaced") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			pk := stored
			c.edit(&pk)
			rec, err := assertedIn(t.Context(), heldRows{rows: []access.PasskeyCredential{pk}}, a, rpID)
			switch {
			case c.live && (err != nil || rec.ID != 7):
				t.Errorf("assertedIn over the verified record = %+v, %v; want it", rec, err)
			case !c.live && !errors.Is(answer(err), access.ErrUnknownCredential):
				t.Errorf("assertedIn over %s = %v, want a refused access.ErrUnknownCredential", c.name, err)
			}
		})
	}
}
