package webauthn

import "github.com/cplieger/access"

// The WebAuthn Signal API payloads (WebAuthn §5.1.10.3 and §5.1.10.4) keep a
// credential manager's passkey list in step with the server, so a deleted
// passkey or an old account name does not linger. This package derives them;
// only the browser can deliver them, through
// PublicKeyCredential.signalAllAcceptedCredentials and signalCurrentUserDetails.

// SignalAllAcceptedCredentials is the payload for the client's
// signalAllAcceptedCredentials call: every credential this relying party still
// accepts for the user.
//
// An EMPTY list is meaningful and is not the same as sending nothing — it tells
// the credential manager to remove every passkey it holds for this account,
// which is the correct signal after the last one is deleted server-side. It
// therefore always serializes as a JSON array, never as null.
type SignalAllAcceptedCredentials struct {
	RPID                     string      `json:"rpId"`
	UserID                   Base64URL   `json:"userId"`
	AllAcceptedCredentialIDs []Base64URL `json:"allAcceptedCredentialIds"`
}

// SignalCurrentUserDetails is the payload for the client's
// signalCurrentUserDetails call: what the account is called now.
type SignalCurrentUserDetails struct {
	RPID        string    `json:"rpId"`
	Name        string    `json:"name"`
	DisplayName string    `json:"displayName"`
	UserID      Base64URL `json:"userId"`
}

// Signals carries both reconciliation payloads for one user, derived together
// because both are read from the same account state and a client that sends one
// wants the other.
type Signals struct {
	CurrentUserDetails     SignalCurrentUserDetails     `json:"currentUserDetails"`
	AllAcceptedCredentials SignalAllAcceptedCredentials `json:"allAcceptedCredentials"`
}

// NewSignals derives both reconciliation payloads from a user and their stored
// credentials. It is pure and cannot fail: every value is read from the user, so
// there is no lookup to go wrong.
func NewSignals(rpID string, user *User) Signals {
	return signals(rpID, user.AuthUser, user.Credentials)
}

// signals derives both payloads for u and creds under rpID. The display name
// falls back to the username, as registration's user entity does, so the
// signal does not blank a name the authenticator already shows.
func signals(rpID string, u *access.User, creds []access.PasskeyCredential) Signals {
	handle := Base64URL(u.WebAuthnHandle)
	// Never nil: an empty list tells the credential manager to remove every
	// passkey (WebAuthn §5.1.10.3), so it must reach the client as [].
	ids := make([]Base64URL, 0, len(creds))
	for i := range creds {
		ids = append(ids, Base64URL(creds[i].CredentialID))
	}
	return Signals{
		AllAcceptedCredentials: SignalAllAcceptedCredentials{
			RPID:                     rpID,
			UserID:                   handle,
			AllAcceptedCredentialIDs: ids,
		},
		CurrentUserDetails: SignalCurrentUserDetails{
			RPID:        rpID,
			UserID:      handle,
			Name:        u.Username,
			DisplayName: displayName(u),
		},
	}
}
