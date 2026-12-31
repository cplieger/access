// Package webauthn is a WebAuthn Level 3 relying party on Go's standard
// library. An app configures one with [New] and wires it into
// account.Rules.Passkeys with [Method]; its registration, discoverable
// sign-in and step-up ceremonies run only through account's operations. It
// imports the root access package and never the reverse.
package webauthn

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/ceremonyfail"
	"github.com/cplieger/access/webauthn/internal/cose"
	"github.com/cplieger/go/core/urlform"
)

//go:generate go run ../internal/cmd/genaaguids

// aaguidEntry maps an authenticator AAGUID to a friendly name.
type aaguidEntry struct {
	UUID string
	Name string
}

var knownAAGUIDMap = func() map[string]string {
	m := make(map[string]string, len(knownAAGUIDTable))
	for _, e := range knownAAGUIDTable {
		m[e.UUID] = e.Name
	}
	return m
}()

// formatAAGUID formats a 16-byte AAGUID as a UUID string (8-4-4-4-12).
//
// An AAGUID is an opaque 128-bit identifier, not a conformant RFC 9562 UUID;
// [uuid.UUID.String] neither validates nor rewrites the version and variant
// bits, so it formats any 16 bytes.
func formatAAGUID(aaguid []byte) string {
	if len(aaguid) != 16 {
		return ""
	}
	return uuid.UUID(aaguid).String()
}

// authenticatorName returns the passkey provider name for a 16-byte AAGUID,
// from the community list at
// https://github.com/passkeydeveloper/passkey-authenticator-aaguids. It
// reports false for an unknown AAGUID or one that is not 16 bytes long. The
// AAGUID is self-asserted by the authenticator under "none" attestation, so
// the name is a display label, never evidence of the authenticator's make.
func authenticatorName(aaguid []byte) (string, bool) {
	name, ok := knownAAGUIDMap[formatAAGUID(aaguid)]
	return name, ok
}

// maxNameSuffix is where a number in a name counts as a word that its person chose, so
// that no number overflows the next one.
const maxNameSuffix = 1_000_000

// nameSuffix reports whether name is a label passkeyFriendlyName derives from
// base -- the bare base (which counts as suffix 1) or "base N" for a positive
// integer N -- and returns that suffix. ok is false for any other name,
// including one like "YubiKey 5 NFC" that merely shares a "base "-prefixed
// string with a different known base ("YubiKey 5"). nextNameSuffix routes
// through this helper so the suffix classification lives in exactly one place.
func nameSuffix(name, base string) (suffix int, ok bool) {
	if name == base {
		return 1, true
	}
	if rest, found := strings.CutPrefix(name, base+" "); found {
		if n, err := strconv.Atoi(rest); err == nil && n >= 1 && n < maxNameSuffix {
			return n, true
		}
	}
	return 0, false
}

// nextNameSuffix returns one past the highest numeric suffix already in use
// among names derived from base: a name equal to base counts as suffix 1 (the
// bare form) and a name "base N" for a positive integer N counts as N. The
// result is 1 when no name matches. Deriving the suffix from the maximum in use
// -- rather than from a count of matches -- keeps generated names unique after
// a non-tail deletion leaves a numbering gap: deleting "Passkey 1" from
// ["Passkey 1", "Passkey 2"] still yields "Passkey 3", not a duplicate
// "Passkey 2".
func nextNameSuffix(existingNames []string, base string) int {
	highest := 0
	for _, name := range existingNames {
		if n, ok := nameSuffix(name, base); ok {
			highest = max(highest, n)
		}
	}
	return highest + 1
}

// passkeyFriendlyName returns a display-only label for a newly registered
// passkey that duplicates no entry in existingNames. A known AAGUID gets its
// registry name ("Chrome on Mac"), numbered from the second of its kind ("Chrome
// on Mac 2"); an unknown one is always numbered ("Passkey 1"). The number is one
// past the highest in use, so a gap left by a deletion never yields a duplicate.
func passkeyFriendlyName(aaguid []byte, existingNames []string) string {
	baseName, known := authenticatorName(aaguid)
	if !known {
		return fmt.Sprintf("Passkey %d", nextNameSuffix(existingNames, "Passkey"))
	}
	// nextNameSuffix returns 1 only when no derived name exists yet, so a
	// suffix of 1 marks the first of its kind and earns the bare base name.
	suffix := nextNameSuffix(existingNames, baseName)
	if suffix == 1 {
		return baseName
	}
	return fmt.Sprintf("%s %d", baseName, suffix)
}

// RelyingParty is a configured relying party, the value [Method] wires.
// Construct one with [New]. The zero value is not usable.
type RelyingParty struct {
	id          string
	displayName string
	// origins is the exact set CheckOrigin accepts; empty only under
	// RPConfig.AllowSubdomains, where the host rule decides alone.
	origins []urlform.Origin
}

// ID returns the relying party identifier ceremonies are bound to. A stored
// credential records the ID it was registered against, so comparing the two is
// how a relying-party rename is detected rather than silently orphaning every
// passkey.
func (rp *RelyingParty) ID() string {
	return rp.id
}

// CheckOrigin returns nil when a ceremony may run at o, else a
// *[access.OriginError]. The host rule comes first: https, or http on
// localhost, at the relying-party ID or a subdomain of it, on any port. Unless
// RPConfig.AllowSubdomains is set, o must then equal on scheme, host and port
// an RPConfig.Origins entry, or by default https://<ID> on the default port
// (plus http://localhost for the ID localhost); a miss is
// [access.OriginRejectNotAllowlisted].
func (rp *RelyingParty) CheckOrigin(o urlform.Origin) error {
	if err := rp.policy(o); err != nil {
		return err
	}
	if len(rp.origins) == 0 || slices.Contains(rp.origins, o) {
		return nil
	}
	return &access.OriginError{Origin: o.String(), RPID: rp.id, Reason: access.OriginRejectNotAllowlisted}
}

// policy is CheckOrigin's host rule. The IP rule runs before the
// scheme rule and is otherwise redundant with the host rule (New refuses an IP
// relying-party ID): it exists so an address that can never carry a passkey is
// reported as that, rather than as a missing scheme or an uncovered host.
func (rp *RelyingParty) policy(o urlform.Origin) *access.OriginError {
	refuse := func(reason access.OriginRejection) *access.OriginError {
		return &access.OriginError{Origin: o.String(), RPID: rp.id, Reason: reason}
	}
	host := o.Host()
	switch {
	case o == urlform.Origin{}:
		return refuse(access.OriginRejectNoOrigin)
	case net.ParseIP(host) != nil:
		return refuse(access.OriginRejectIPHost)
	case o.Scheme() == "http" && host != localhost:
		return refuse(access.OriginRejectInsecureScheme)
	case host != rp.id && !strings.HasSuffix(host, "."+rp.id):
		return refuse(access.OriginRejectHostNotCovered)
	}
	return nil
}

// RPConfig identifies the relying party that a [New]-constructed
// [RelyingParty] serves. The ID and display name would otherwise sit as
// adjacent same-typed string parameters, where a silent swap ships a broken
// RP ID; the field names make each value's role explicit at the call site.
//
// The origin a ceremony expects is the origin it is begun at, judged by
// [RelyingParty.CheckOrigin]. By default only the relying party's exact origin
// is accepted; Origins replaces that set and AllowSubdomains widens it.
type RPConfig struct {
	// ID is the relying party identifier, an effective domain
	// (e.g. "example.com"), spelled in lowercase. See [ValidateRPID].
	ID string
	// DisplayName is the human-readable relying party name shown by
	// authenticators.
	DisplayName string
	// Origins, when set, is the exact list of origins ceremonies may run at
	// (scheme, host and port), e.g. "https://app.example.com". Each must be
	// the ID or a subdomain of it: New refuses an entry the host rule rejects.
	Origins []string
	// AllowSubdomains widens the default (empty Origins) from the exact origin
	// to every subdomain and port of ID. It cannot be combined with Origins,
	// and is unsafe wherever another host under ID can run script.
	AllowSubdomains bool
}

// New creates a configured [RelyingParty]. An RPConfig with an empty ID is
// rejected here with an error naming the field, an illegal ID with one
// matching [ErrIllegalRPID], and Origins set beside AllowSubdomains with an
// error naming both, so a misconfigured relying party surfaces at construction
// rather than as a failed ceremony. An Origins entry that is not a usable
// origin, or that the host rule would refuse, is rejected with a
// *[OriginsError] naming the entry.
func New(rp RPConfig) (*RelyingParty, error) {
	if rp.ID == "" {
		return nil, errors.New("access/webauthn: RPConfig.ID is required")
	}
	if err := ValidateRPID(rp.ID); err != nil {
		return nil, err
	}
	if rp.AllowSubdomains && len(rp.Origins) > 0 {
		return nil, errors.New("access/webauthn: RPConfig.Origins and RPConfig.AllowSubdomains cannot be set together")
	}
	r := &RelyingParty{id: rp.ID, displayName: rp.DisplayName}
	for i, entry := range rp.Origins {
		o, oe := r.listedOrigin(entry)
		if oe != nil {
			return nil, &OriginsError{Err: oe, Entry: entry, RPID: rp.ID, Index: i}
		}
		r.origins = append(r.origins, o)
	}
	if len(r.origins) == 0 && !rp.AllowSubdomains {
		exact, err := defaultOrigins(rp.ID)
		if err != nil {
			return nil, err
		}
		r.origins = exact
	}
	return r, nil
}

// listedOrigin parses an RPConfig.Origins entry and applies the host rule to
// it, answering the refusal of either.
func (rp *RelyingParty) listedOrigin(entry string) (urlform.Origin, error) {
	o, err := urlform.ParseOrigin(entry)
	if err != nil {
		return urlform.Origin{}, err
	}
	if refusal := rp.policy(o); refusal != nil {
		return urlform.Origin{}, refusal
	}
	return o, nil
}

// The begins' refusals.
var (
	errUserHandleSize = errors.New("access/webauthn: the user handle is not 1 to 64 bytes")
	errNoPasskeys     = errors.New("access/webauthn: the user holds no passkey to reauthenticate with")
)

// challengeBytes is each ceremony's challenge size, above WebAuthn §13.4.3's
// floor of 16 random bytes.
const challengeBytes = 32

// newCeremony starts a ceremony of kind under rp at origin, expiring
// access.PasskeyCeremonyTimeout after now. It copies userHandle and each
// allowed ID, so the state never changes after the begin.
func (rp *RelyingParty) newCeremony(kind ceremonyKind, origin urlform.Origin, userHandle []byte, allowed [][]byte, now time.Time) *ceremonyState {
	challenge := make([]byte, challengeBytes)
	rand.Read(challenge) // never returns an error (Go 1.24+); it crashes instead
	st := &ceremonyState{
		kind:       kind,
		origin:     origin,
		rpID:       rp.id,
		challenge:  challenge,
		userHandle: slices.Clone(userHandle),
		expires:    now.Add(access.PasskeyCeremonyTimeout),
	}
	for _, id := range allowed {
		st.allowed = append(st.allowed, slices.Clone(id))
	}
	return st
}

// checkUserHandle applies WebAuthn §5.4.3's bound on a user handle.
func checkUserHandle(handle []byte) error {
	if len(handle) == 0 || len(handle) > maxUserHandleBytes {
		return errUserHandleSize
	}
	return nil
}

// timeoutMillis is the options' timeout member, the ceremony's own deadline.
func timeoutMillis() int {
	return int(access.PasskeyCeremonyTimeout.Milliseconds())
}

// displayName is the name an authenticator shows for u: its display name,
// else its username.
func displayName(u *access.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

// credentialDescriptors lists creds for excludeCredentials or
// allowCredentials (WebAuthn §5.8.3), each with the transports its record
// holds.
func credentialDescriptors(creds []access.PasskeyCredential) []credentialDescriptor {
	if len(creds) == 0 {
		return nil
	}
	out := make([]credentialDescriptor, len(creds))
	for i := range creds {
		var transports []authenticatorTransport
		if creds[i].Transport != "" {
			for t := range strings.SplitSeq(creds[i].Transport, ",") {
				transports = append(transports, authenticatorTransport(t))
			}
		}
		out[i] = credentialDescriptor{Type: publicKeyCredentialType, ID: slices.Clone(creds[i].CredentialID), Transports: transports}
	}
	return out
}

// registrationOptions starts a registration ceremony for u at origin, at
// now, excluding creds: WebAuthn §5.4's creation options and the state that
// verifies their answer. An origin that fails [RelyingParty.CheckOrigin]
// returns its *[access.OriginError] unchanged, and a user handle outside 1 to
// 64 bytes is refused (WebAuthn §5.4.3). The three ML-DSA parameter sets are
// offered ahead of EdDSA, ES256 and RS256, so a post-quantum authenticator
// registers a post-quantum credential and every other one still registers.
func (rp *RelyingParty) registrationOptions(u *access.User, creds []access.PasskeyCredential, origin urlform.Origin, now time.Time) (*credentialCreationOptions, *ceremonyState, error) {
	if err := rp.CheckOrigin(origin); err != nil {
		return nil, nil, err
	}
	if err := checkUserHandle(u.WebAuthnHandle); err != nil {
		return nil, nil, err
	}
	st := rp.newCeremony(ceremonyRegistration, origin, u.WebAuthnHandle, nil, now)
	offered := cose.Offered()
	params := make([]credentialParameter, len(offered))
	for i, alg := range offered {
		params[i] = credentialParameter{Type: publicKeyCredentialType, Algorithm: coseAlgorithm(alg)}
	}
	return &credentialCreationOptions{
		RelyingParty: relyingPartyEntity{Name: rp.displayName, ID: rp.id},
		User: userEntity{
			Name:        u.Username,
			DisplayName: displayName(u),
			ID:          slices.Clone(st.userHandle),
		},
		Challenge:  slices.Clone(st.challenge),
		Parameters: params,
		AuthenticatorSelection: authenticatorSelection{
			ResidentKey:        residentKeyRequired,
			RequireResidentKey: true,
			UserVerification:   verificationRequired,
		},
		ExcludeCredentials: credentialDescriptors(creds),
		Timeout:            timeoutMillis(),
		Extensions:         registrationExtensions{CredProps: true},
	}, st, nil
}

// assertionOptions starts an assertion ceremony of kind at origin, at now:
// WebAuthn §5.5's request options and their state. u and allow, the passkeys
// it may answer with, are a reauthentication's user and nil for a login.
func (rp *RelyingParty) assertionOptions(origin urlform.Origin, kind ceremonyKind, u *access.User, allow []access.PasskeyCredential, now time.Time) (*credentialRequestOptions, *ceremonyState, error) {
	if err := rp.CheckOrigin(origin); err != nil {
		return nil, nil, err
	}
	var handle []byte
	var allowed [][]byte
	if u != nil {
		handle = u.WebAuthnHandle
		if err := checkUserHandle(handle); err != nil {
			return nil, nil, err
		}
		if len(allow) == 0 {
			return nil, nil, errNoPasskeys
		}
		for i := range allow {
			allowed = append(allowed, allow[i].CredentialID)
		}
	}
	st := rp.newCeremony(kind, origin, handle, allowed, now)
	return &credentialRequestOptions{
		RelyingPartyID:   rp.id,
		UserVerification: verificationRequired,
		Challenge:        slices.Clone(st.challenge),
		AllowCredentials: credentialDescriptors(allow),
		Timeout:          timeoutMillis(),
	}, st, nil
}

// errResponseRead is a finish whose response reader failed. A reader's own
// text can quote what it refused (a request body's malformed chunk or
// trailer), so the refusal carries none of it.
var errResponseRead = errors.New("access/webauthn: the authenticator response could not be read")

// readResponse reads one authenticator response under the
// access.MaxPasskeyResponseBytes cap. A response over it is the finish's
// refusal (ceremonyfail); a failed read is errResponseRead, a fault of the
// caller's reader rather than the response, joined only with
// context.Canceled or context.DeadlineExceeded when the read ended on one.
func readResponse(response io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(response, access.MaxPasskeyResponseBytes+1))
	if err != nil {
		for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
			if errors.Is(err, cause) {
				return nil, fmt.Errorf("%w: %w", errResponseRead, cause)
			}
		}
		return nil, errResponseRead
	}
	if len(body) > access.MaxPasskeyResponseBytes {
		return nil, ceremonyfail.Wrap(access.ErrPasskeyResponseTooLarge)
	}
	return body, nil
}
