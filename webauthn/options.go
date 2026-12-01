package webauthn

// These types are WebAuthn §5.4 PublicKeyCredentialCreationOptions and §5.5
// PublicKeyCredentialRequestOptions in their JSON form (WebAuthn §5.1.8), whose
// camelCase members the browser's parsers read, so no member may be renamed.

// credentialType is the credential type of a public key credential. The
// specification defines exactly one value and marks the enumeration extensible.
type credentialType string

// publicKeyCredentialType is the only credential type WebAuthn defines.
const publicKeyCredentialType credentialType = "public-key"

// authenticatorTransport is a transport an authenticator may be reached over
// (WebAuthn §5.8.4), as the credential record holds it. Clients ignore a value
// they do not know, so the record's values pass through unchecked.
type authenticatorTransport string

// userVerificationRequirement is the relying party's user-verification
// requirement for a ceremony (WebAuthn §5.8.6).
type userVerificationRequirement string

// verificationRequired is the requirement every ceremony sends.
const verificationRequired userVerificationRequirement = "required"

// residentKeyRequirement is the relying party's requirement for a
// client-side discoverable credential (WebAuthn §5.4.6).
type residentKeyRequirement string

// residentKeyRequired is the requirement every registration sends, since a
// passkey sign-in is discoverable.
const residentKeyRequired residentKeyRequirement = "required"

// coseAlgorithm is a COSE algorithm identifier, the value a relying party names
// to ask for a particular signature algorithm.
type coseAlgorithm int

// relyingPartyEntity describes the relying party a credential is registered to
// (WebAuthn §5.4.2).
type relyingPartyEntity struct {
	// Name is the human-palatable relying party name, for display only.
	Name string `json:"name"`
	// ID is the relying party identifier, which sets the RP ID.
	ID string `json:"id"`
}

// userEntity describes the user account a credential is registered to
// (WebAuthn §5.4.3).
type userEntity struct {
	// Name is a human-palatable account identifier, for display only.
	Name string `json:"name"`
	// DisplayName is a human-palatable name for the account holder, for display
	// only.
	DisplayName string `json:"displayName"`
	// ID is the user handle. Authentication and authorization decisions are made
	// on this value, never on the two names above.
	ID base64URL `json:"id"`
}

// credentialParameter names a credential type and signature algorithm the
// relying party will accept (WebAuthn §5.3).
type credentialParameter struct {
	Type      credentialType `json:"type"`
	Algorithm coseAlgorithm  `json:"alg"`
}

// credentialDescriptor refers to an existing credential (WebAuthn §5.8.3).
type credentialDescriptor struct {
	Type       credentialType           `json:"type"`
	ID         base64URL                `json:"id"`
	Transports []authenticatorTransport `json:"transports,omitempty"`
}

// authenticatorSelection is the relying party's criteria for which
// authenticators may be used (WebAuthn §5.4.4).
type authenticatorSelection struct {
	ResidentKey      residentKeyRequirement      `json:"residentKey,omitempty"`
	UserVerification userVerificationRequirement `json:"userVerification,omitempty"`
	// RequireResidentKey is true when ResidentKey is required, since a Level 1
	// client reads only this member (WebAuthn §5.4.4).
	RequireResidentKey bool `json:"requireResidentKey,omitempty"`
}

// registrationExtensions are the client extension inputs a registration
// requests. It carries only credProps, because that is the only extension this
// library requests; an extension that is not requested is never reported, so a
// member for one would always be false.
type registrationExtensions struct {
	// CredProps requests the Credential Properties extension, whose output tells
	// the relying party whether the new credential is discoverable.
	CredProps bool `json:"credProps,omitempty"`
}

// credentialCreationOptions is WebAuthn §5.4
// PublicKeyCredentialCreationOptions: everything the client needs to create a
// credential.
type credentialCreationOptions struct {
	RelyingParty           relyingPartyEntity     `json:"rp"`
	AuthenticatorSelection authenticatorSelection `json:"authenticatorSelection"`
	User                   userEntity             `json:"user"`
	Challenge              base64URL              `json:"challenge"`
	Parameters             []credentialParameter  `json:"pubKeyCredParams,omitempty"`
	ExcludeCredentials     []credentialDescriptor `json:"excludeCredentials,omitempty"`
	Timeout                int                    `json:"timeout,omitempty"`
	Extensions             registrationExtensions `json:"extensions"`
}

// credentialRequestOptions is WebAuthn §5.5
// PublicKeyCredentialRequestOptions: everything the client needs to produce an
// assertion.
type credentialRequestOptions struct {
	RelyingPartyID   string                      `json:"rpId,omitempty"`
	UserVerification userVerificationRequirement `json:"userVerification,omitempty"`
	Challenge        base64URL                   `json:"challenge"`
	AllowCredentials []credentialDescriptor      `json:"allowCredentials,omitempty"`
	Timeout          int                         `json:"timeout,omitempty"`
}
