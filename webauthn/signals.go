package webauthn

import "github.com/cplieger/access"

// The WebAuthn Signal API payloads (WebAuthn §5.1.10.3 and §5.1.10.4) keep a
// credential manager's passkey list in step with the server, so a deleted
// passkey or an old account name does not linger. This package derives them;
// only the browser can deliver them, through
// PublicKeyCredential.signalAllAcceptedCredentials and signalCurrentUserDetails.

// signalAllAcceptedCredentials is the payload for the client's
// signalAllAcceptedCredentials call: every credential this relying party still
// accepts for the user.
type signalAllAcceptedCredentials struct {
	RPID                     string      `json:"rpId"`
	UserID                   base64URL   `json:"userId"`
	AllAcceptedCredentialIDs []base64URL `json:"allAcceptedCredentialIds"`
}

// signalCurrentUserDetails is the payload for the client's
// signalCurrentUserDetails call: what the account is called now.
type signalCurrentUserDetails struct {
	RPID        string    `json:"rpId"`
	Name        string    `json:"name"`
	DisplayName string    `json:"displayName"`
	UserID      base64URL `json:"userId"`
}

// signalPayloads carries both reconciliation payloads for one user, derived
// together because both are read from the same account state and a client
// that sends one wants the other.
type signalPayloads struct {
	CurrentUserDetails     signalCurrentUserDetails     `json:"currentUserDetails"`
	AllAcceptedCredentials signalAllAcceptedCredentials `json:"allAcceptedCredentials"`
}

// signals derives both payloads for u and creds under rpID. The display name
// falls back to the username, as registration's user entity does, so the
// signal does not blank a name the authenticator already shows.
func signals(rpID string, u *access.User, creds []access.PasskeyCredential) signalPayloads {
	handle := base64URL(u.WebAuthnHandle)
	// Never nil: an empty list tells the credential manager to remove every
	// passkey (WebAuthn §5.1.10.3), so it must reach the client as [].
	ids := make([]base64URL, 0, len(creds))
	for i := range creds {
		ids = append(ids, base64URL(creds[i].CredentialID))
	}
	return signalPayloads{
		AllAcceptedCredentials: signalAllAcceptedCredentials{
			RPID:                     rpID,
			UserID:                   handle,
			AllAcceptedCredentialIDs: ids,
		},
		CurrentUserDetails: signalCurrentUserDetails{
			RPID:        rpID,
			UserID:      handle,
			Name:        u.Username,
			DisplayName: displayName(u),
		},
	}
}
