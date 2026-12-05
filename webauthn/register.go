package webauthn

import (
	"slices"
	"strings"
	"time"

	"github.com/cplieger/access"
)

// register runs WebAuthn §7.1's registration ceremony at now for u on body,
// a RegistrationResponseJSON answering st, and returns the credential record
// to store. The alg step is cose.ParseKey's: it parses only the algorithms
// the creation options offer.
func (rp *RelyingParty) register(st *ceremonyState, u *access.User, body []byte, now time.Time) (*access.PasskeyCredential, error) {
	if err := st.check(now, ceremonyRegistration); err != nil {
		return nil, err
	}
	if err := st.under(rp); err != nil {
		return nil, err
	}
	if err := st.heldBy(u.WebAuthnHandle); err != nil {
		return nil, err
	}
	r, err := parseRegistrationResponse(body)
	if err != nil {
		return nil, err
	}
	hash, err := verifyClientData(r.clientDataJSON, clientDataCreate, st.challenge, st.origin)
	if err != nil {
		return nil, err
	}
	if originErr := rp.expects(st.origin); originErr != nil {
		return nil, originErr
	}
	o, err := parseAttestationObject(r.attestationObject)
	if err != nil {
		return nil, err
	}
	a, key, err := registrationAuthData(o.authData, st.rpID, r.rawID)
	if err != nil {
		return nil, err
	}
	if err := o.verifyStatement(key, hash); err != nil {
		return nil, err
	}
	// rk false is the client reporting a credential no discoverable login can
	// use (WebAuthn §10.1.3); an absent report is accepted (§7.1's extension
	// step).
	if r.residentKey != nil && !*r.residentKey {
		return nil, access.ErrNotDiscoverable
	}
	return credentialRecord(st, u, r, a), nil
}

// credentialRecord is WebAuthn §7.1's credentialRecord in access's names, the
// flag booleans decoded from the octet. Name is left for the caller, which
// derives it from the user's other passkeys.
func credentialRecord(st *ceremonyState, u *access.User, r *registrationResponse, a *authData) *access.PasskeyCredential {
	up, uv, be, bs := access.DecodePasskeyFlags(a.flags)
	return &access.PasskeyCredential{
		UserID: u.ID,
		// Clipped, so growing one cannot write over the next: authData holds
		// the AAGUID, the ID and the key in that order (WebAuthn §6.5.1).
		CredentialID:   slices.Clip(a.attested.id),
		PublicKey:      a.attested.publicKey,
		AAGUID:         slices.Clip(a.attested.aaguid),
		SignCount:      a.signCount,
		RawFlags:       a.flags,
		UserPresent:    up,
		UserVerified:   uv,
		BackupEligible: be,
		BackupState:    bs,
		Transport:      strings.Join(r.transports, ","),
		Attachment:     r.attachment,
		RPID:           st.rpID,
		Discoverable:   r.residentKey,
	}
}
