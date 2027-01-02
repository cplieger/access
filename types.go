package access

import (
	"log/slog"
	"slices"
	"time"

	"github.com/cplieger/go/core/masked"
)

// Method names how a principal was authenticated. Values outside the
// constants below are app-defined and opaque to the library.
type Method string

// Auth method identifiers stored in sessions and used for method guards.
const (
	MethodPassword     Method = "password"
	MethodPasskey      Method = "passkey"
	MethodOIDC         Method = "oidc"
	MethodTOTP         Method = "totp"
	MethodRecoveryCode Method = "recovery_code"
	MethodAPIKey       Method = "api_key"
	MethodBypass       Method = "bypass"
)

// OIDCIdentity is an account's link to an identity provider. The zero
// value means unlinked.
type OIDCIdentity struct {
	Issuer  string
	Subject string
}

// IsZero reports whether i links no identity.
func (i OIDCIdentity) IsZero() bool { return i == OIDCIdentity{} }

// User represents an authenticated user account.
type User struct {
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// ConfirmedAt is when the user proved that mail to Username reaches them;
	// zero while they have not. A new Username sets it to zero.
	ConfirmedAt time.Time `json:"confirmed_at,omitzero"`
	// Username is the canonical form ([NormalizeUsername]) of the user's mail
	// address, or for a user of a login service that gives none its name there.
	Username     string       `json:"username"`
	DisplayName  string       `json:"display_name,omitempty"`
	PasswordHash Hash         `json:"-"`
	OIDC         OIDCIdentity `json:"-"`
	// OIDCName is what the provider called OIDC at the last sign-in or link:
	// its verified email, else its preferred_username, empty when it gave none
	// a page can show. It is for people to read and proves nothing.
	OIDCName string `json:"-"`

	// WebAuthnHandle is the account's WebAuthn user handle, which an
	// authenticator returns during a discoverable login. Set it once with
	// [GenerateWebAuthnHandle] and never change it: every registered passkey is
	// bound to it, so a new handle orphans them all. It is derived from no other
	// field, because an authenticator may reveal it without verifying the user.
	WebAuthnHandle []byte `json:"-"`

	// Rights are the names of what the user may do, in the order of the app's
	// list ([User.May]). An owner's count for nothing while Owner is set.
	Rights []string `json:"rights,omitempty"`

	// MadeBy is the way the account came: from the first to the one who made or
	// invited it, each by its number and by what it was called then, also once it
	// is gone; nil for one that came by itself. It is written with the account and
	// never changed.
	MadeBy []Maker `json:"-"`

	ID int64 `json:"id"`
	// RecoveryGeneration is raised by every change that ends the user's
	// temporary-password sign-ins in progress: an issue, SetPassword, a
	// change of its RightUsers (a single sign-on sync's included), an owner or
	// enabled-state change, a second-factor reset, and each finish of one.
	// A [Browser] keeps the one of its last sign-in, so each raise also makes
	// every browser a new one for binding a first second factor. A store keeps
	// it as written.
	RecoveryGeneration uint64 `json:"-"`
	// GrantGeneration is raised with RecoveryGeneration and by every other
	// change that may take the account back from somebody: a sign-in method
	// set, replaced or removed, a recovery code used or replaced, other
	// sessions ended, a move to single sign-on. A temporary password this user
	// gave ends with it ([TemporaryPassword.GivenUnder]). A store keeps it as
	// written.
	GrantGeneration uint64 `json:"-"`
	Enabled         bool   `json:"-"`
	// Owner marks a break-glass account; an owner has every right.
	Owner bool `json:"-"`
	// WaitingApproval marks a registration an admin has not approved yet;
	// such an account is also not Enabled.
	WaitingApproval bool `json:"-"`
	// Away is why the login service no longer lets the user in, until it does
	// again. While it is the only way in they have, their API keys and invitations
	// rest. It outlasts the link of somebody who was taken off the service, until
	// they have signed in again.
	Away Away `json:"-"`
}

// Away is a reason of [User.Away], empty for none.
type Away string

const (
	// AwayRefused is a user the login service refuses, or does not know any more.
	AwayRefused Away = "refused"
	// AwayNotAdmitted is one the app's own rule on who may come in refuses by
	// what the login service says of them now, as after they left a group.
	AwayNotAdmitted Away = "not_admitted"
	// AwayUnreachable is one of whom the login service has said nothing for a week.
	AwayUnreachable Away = "unreachable"
)

// Clone returns a deep copy, or nil for a nil u.
func (u *User) Clone() *User {
	if u == nil {
		return nil
	}
	c := *u
	c.WebAuthnHandle = slices.Clone(u.WebAuthnHandle)
	c.Rights = slices.Clone(u.Rights)
	c.MadeBy = slices.Clone(u.MadeBy)
	return &c
}

// Maker is one step of [User.MadeBy]: a user, or an API key of the user in the
// step before it. One of the two is set.
type Maker struct {
	// Name is the user's username, or the key's label, when the account was made.
	Name   string `json:"name,omitempty"`
	UserID int64  `json:"user,omitempty"`
	KeyID  int64  `json:"key,omitempty"`
}

// LogValue emits the id, username, rights, owner and waiting flags, and
// presence markers for the password hash, the WebAuthn handle and the OIDC
// link.
func (u User) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int64("id", u.ID),
		slog.String("username", u.Username),
		slog.Any("rights", u.Rights),
		slog.Bool("owner", u.Owner),
		slog.Bool("waiting_approval", u.WaitingApproval),
		slog.Bool("has_password", !u.PasswordHash.IsZero()),
		slog.Bool("has_webauthn_handle", len(u.WebAuthnHandle) > 0),
		slog.Bool("has_oidc", !u.OIDC.IsZero()),
	)
}

// Session is a server-side session record. Its wire view is the HTTP
// layer's, so it carries no JSON tags beyond keeping the hash out.
type Session struct {
	CreatedAt    time.Time
	LastActivity time.Time
	// AuthTime is the last full sign-in: a sign-in, or a step-up by
	// anything but a TOTP code alone; for single sign-on the provider's
	// auth_time, zero when it stated none.
	AuthTime time.Time
	// StepUpTime is the last step-up of any kind, zero for none.
	StepUpTime time.Time
	ID         string // 128-bit random hex; stable across a token rotation
	TokenHash  Hash   `json:"-"`
	// BrowserID names the [Browser] the session was made on, also once that is
	// gone; empty for one made before the browser was known.
	BrowserID  string
	AuthMethod Method
	UserAgent  string // sanitised and capped at 256 bytes by its writer
	Label      string // user-editable, at most 64 runes
	LastIP     string // netip.Addr.String() of the client, as its writer last recorded it
	UserID     int64
	// IdleCap and AbsoluteCap are this session's own limits since its last
	// use and since its creation; a zero or negative cap is none.
	// [SessionDeadlines] applies them.
	IdleCap     time.Duration
	AbsoluteCap time.Duration
	// TrustedDevice is whether the person called the device trusted at the
	// sign-in, which gives the session SessionTimeouts.TrustedIdle; a
	// rotation keeps it. A browser that only signed in here before is a known
	// one (ratelimit), which keeps nobody signed in.
	TrustedDevice bool
	// MultiFactor is whether the sign-in that made the session proved two
	// factors, or came through single sign-on, whose second factor is the
	// provider's; a rotation keeps it.
	MultiFactor bool
	// ViaProvider is whether single sign-on made the session or confirmed it
	// since, so that it ends when the provider lets its user in no more; a
	// rotation keeps it, whatever AuthMethod says then.
	ViaProvider bool
	// RenewedAt is when the cookie last changed for its age, zero for never
	// (account.Service.RenewSession). A changed cookie has an addition behind
	// the token: Renewal is its hash, and PreviousRenewal that of the cookie
	// before, zero for the first one, which had none. That one works until the
	// new one is used, and then until PreviousUntil. TokenHash stays; a
	// rotation that changes it clears all four.
	RenewedAt       time.Time
	PreviousUntil   time.Time
	Renewal         Hash `json:"-"`
	PreviousRenewal Hash `json:"-"`
}

// LogValue emits the session's identity and times, never the hash.
func (s Session) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", s.ID),
		slog.Int64("user_id", s.UserID),
		slog.String("auth_method", string(s.AuthMethod)),
		slog.Time("created_at", s.CreatedAt),
		slog.Time("last_activity", s.LastActivity),
		slog.Time("auth_time", s.AuthTime),
		slog.Time("step_up_time", s.StepUpTime),
		slog.Bool("multi_factor", s.MultiFactor),
		slog.Bool("trusted_device", s.TrustedDevice),
	)
}

// SessionRef names one session of one user; the zero value matches nothing.
type SessionRef struct {
	ID     string
	UserID int64
}

// Browser is one a person has completed a sign-in on. Until it has failed
// [BrowserFailures] times in a row, or went [BrowserLifetime] without a sign-in,
// its tries at that person's account are counted on it alone, so nobody who
// guesses from elsewhere can keep it out.
type Browser struct {
	FirstUsed time.Time // its first completed sign-in
	LastUsed  time.Time // its last one
	ID        string    // 128-bit random hex; stays when the token changes
	// TokenHash is the hash of the token in its cookie. Each completed sign-in
	// gives it another.
	TokenHash Hash   `json:"-"`
	UserAgent string // of its last sign-in, sanitised and capped as a session's
	LastIP    string // of its last sign-in, as a session's
	UserID    int64
	// Generation is its user's [User.RecoveryGeneration] at its last sign-in:
	// after a reset it is a new browser for binding a first second factor.
	Generation uint64
	Failures   int // failed tries since its last completed sign-in
}

const (
	// BrowserFailures is how many failed tries in a row end a [Browser].
	BrowserFailures = 10
	// BrowserLifetime is how long a [Browser] lasts without a sign-in.
	BrowserLifetime = 180 * 24 * time.Hour
)

// Known reports whether b is still a known browser at now.
func (b *Browser) Known(now time.Time) bool {
	return b.Failures < BrowserFailures && now.Before(b.LastUsed.Add(BrowserLifetime))
}

// BrowserRef names one browser of one user; the zero value matches nothing.
type BrowserRef struct {
	ID     string
	UserID int64
}

// SessionActivity is what an active verified request writes back.
type SessionActivity struct {
	At time.Time
	IP string
}

// AuthenticatorAttachment reports how the authenticator that created a
// credential is attached to the client device.
type AuthenticatorAttachment string

// The attachment modalities defined by WebAuthn §5.4.5. The zero value means
// the client did not report one, which is legal.
const (
	AttachmentPlatform      AuthenticatorAttachment = "platform"
	AttachmentCrossPlatform AuthenticatorAttachment = "cross-platform"
)

// PasskeyCredential represents a WebAuthn/FIDO2 credential registered to a user.
//
// The field set is the credential record of WebAuthn §Credential Record. Every
// item that specification lists as RECOMMENDED is here, so a store persisting
// all of it can execute both the registration and the assertion algorithms.
type PasskeyCredential struct {
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`

	// Discoverable is the credProps.rk extension output; nil means the client
	// did not report it. Registration requests credProps and refuses a reported
	// false, so a stored false should not occur. It is the only extension output
	// stored, because credProps is the only extension requested.
	Discoverable *bool `json:"-"`

	// RPID is the relying-party ID the credential was registered against. It
	// decides where the credential can be used, so a change to the relying
	// party's ID can be audited against it rather than silently orphaning every
	// passkey.
	RPID string `json:"-"`

	Transport string `json:"transport,omitempty"`
	Name      string `json:"name"`

	// Attachment is how the authenticator was attached at registration. Empty
	// when the client did not report it.
	Attachment AuthenticatorAttachment `json:"-"`

	CredentialID []byte `json:"-"`
	PublicKey    []byte `json:"-"`
	AAGUID       []byte `json:"-"`

	ID     int64 `json:"id"`
	UserID int64 `json:"user_id"`

	SignCount uint32 `json:"-"`

	// RawFlags is the authenticator-data flags octet, written at registration
	// and by each login's [PasskeyLoginUpdate]; it is the only flag input this
	// library reads, and it keeps the AT and ED bits the booleans below drop.
	// Those booleans are a decoded view nothing here reads back. A store MUST
	// persist the octet: a real registration sets user presence, so a zero
	// octet means the store dropped it, and the webauthn package then refuses
	// the next login whose authenticator asserts backup eligibility (rule 8 of
	// the account package's store contract).
	RawFlags uint8 `json:"-"`

	BackupEligible bool `json:"backup_eligible"`
	BackupState    bool `json:"-"`
	UserPresent    bool `json:"-"`

	// UserVerified is the specification's uvInitialized: it latches true once
	// any assertion has verified the user. To decide whether one PARTICULAR
	// ceremony verified the user, read that ceremony's own authenticator data.
	UserVerified bool `json:"-"`

	CloneWarning bool `json:"-"`
}

// Clone returns a deep copy, or nil for a nil c.
func (c *PasskeyCredential) Clone() *PasskeyCredential {
	if c == nil {
		return nil
	}
	cp := *c
	if c.Discoverable != nil {
		cp.Discoverable = new(*c.Discoverable)
	}
	cp.CredentialID = slices.Clone(c.CredentialID)
	cp.PublicKey = slices.Clone(c.PublicKey)
	cp.AAGUID = slices.Clone(c.AAGUID)
	return &cp
}

// PasskeyLoginUpdate is the custody write after an assertion. It carries the
// flags octet, which the store decodes with [DecodePasskeyFlags], so the
// octet and the booleans cannot diverge.
type PasskeyLoginUpdate struct {
	At           time.Time
	SignCount    uint32
	RawFlags     uint8
	CloneWarning bool
}

// Authenticator-data flag bits (WebAuthn §6.1, "flags").
const (
	flagUserPresent    = 1 << 0
	flagUserVerified   = 1 << 2
	flagBackupEligible = 1 << 3
	flagBackupState    = 1 << 4
)

// DecodePasskeyFlags is the one decoder of the authenticator-data flags
// octet.
func DecodePasskeyFlags(octet uint8) (userPresent, userVerified, backupEligible, backupState bool) {
	return octet&flagUserPresent != 0, octet&flagUserVerified != 0,
		octet&flagBackupEligible != 0, octet&flagBackupState != 0
}

// PasskeyRef identifies one passkey credential together with the user who
// must own it. Rename/delete operations take the pair as one value so the
// ownership check cannot be silently disarmed by swapping two adjacent int64
// arguments: the field names make each value's role explicit at the call site.
// The zero value identifies nothing: no stored credential has ID or UserID
// zero, so an operation given a zero or partial ref affects no row (fails
// closed).
type PasskeyRef struct {
	// ID is the credential row ID (PasskeyCredential.ID).
	ID int64
	// UserID is the owning user; an operation must affect the credential only
	// when it belongs to this user.
	UserID int64
}

// KeyRef identifies one API key together with the user who must own it.
// See [PasskeyRef] for why the pair travels as one value. The zero value
// identifies nothing: no stored key has ID or UserID zero, so an operation
// given a zero or partial ref affects no row (fails closed).
type KeyRef struct {
	// ID is the key row ID (Key.ID).
	ID int64
	// UserID is the owning user; an operation must affect the key only when
	// it belongs to this user.
	UserID int64
}

// Key represents a machine-to-machine API key for a user.
type Key struct {
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"` // zero = never
	// LastUsedAt is the current secret's last use, as the Authenticator's
	// touch records it; a rotation zeroes it, so zero after a rotation means
	// the new secret is unused.
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	// PreviousUntil bounds the overlap in which PreviousHash still verifies.
	PreviousUntil time.Time `json:"previous_until,omitzero"`
	KeyHash       Hash      `json:"-"`
	// PreviousHash is a secret a rotation superseded and kept for its
	// overlap, zero when none; it verifies while [Key.PreviousSecretUsable].
	PreviousHash Hash     `json:"-"`
	KeyPrefix    string   `json:"key_prefix"`
	KeySuffix    string   `json:"key_suffix"`
	Label        string   `json:"label"`
	Rights       []string `json:"rights"` // names of the app's list; each counts while UserID's user has it too
	// LineageIDs is the key's ancestor path, fixed at mint: root first, the
	// key's own ID last. A key minted by a key has its parent's path plus its
	// own ID; a key a session or an out-of-band actor minted has its own ID
	// alone. Revoking a key revokes every key whose path contains it, and a
	// user it makes keeps the path in [User.MadeBy]. Store key IDs are never
	// reused, so a path names its keys for the life of the store.
	LineageIDs []int64 `json:"lineage_ids"`
	ID         int64   `json:"id"`
	UserID     int64   `json:"user_id"`
	// Paused is whether its user switched this key off, and PausedAbove
	// whether a key above it is: neither secret verifies while one is set
	// ([Key.Off]).
	Paused      bool `json:"paused"`
	PausedAbove bool `json:"paused_above"`
}

// Off reports whether k is switched off, by itself or with a key above it.
func (k *Key) Off() bool { return k.Paused || k.PausedAbove }

// KeyUse is what a change of a key's use writes.
type KeyUse struct {
	Rights              []string
	Paused, PausedAbove bool
}

// KeySecret is the part of a [Key] a rotation replaces: the new secret's
// hash and display parts, and the superseded secret with its overlap bound.
type KeySecret struct {
	PreviousUntil time.Time
	KeyHash       Hash
	PreviousHash  Hash
	KeyPrefix     string
	KeySuffix     string
}

// ParentKeyID is the key that minted k (the second-last ID of LineageIDs),
// or 0 for a key a session or an out-of-band actor minted.
func (k Key) ParentKeyID() int64 {
	if n := len(k.LineageIDs); n >= 2 {
		return k.LineageIDs[n-2]
	}
	return 0
}

// PreviousSecretUsable reports whether k's previous secret verifies at now:
// PreviousHash is set, now is before PreviousUntil, and the current secret
// is unused (LastUsedAt zero).
func (k *Key) PreviousSecretUsable(now time.Time) bool {
	return !k.PreviousHash.IsZero() && now.Before(k.PreviousUntil) && k.LastUsedAt.IsZero()
}

// Clone returns a deep copy, or nil for a nil k.
func (k *Key) Clone() *Key {
	if k == nil {
		return nil
	}
	c := *k
	c.Rights = slices.Clone(k.Rights)
	c.LineageIDs = slices.Clone(k.LineageIDs)
	return &c
}

// LogValue emits the id, user, prefix, suffix and rights, never KeyHash.
func (k Key) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int64("id", k.ID),
		slog.Int64("user_id", k.UserID),
		slog.String("prefix", k.KeyPrefix),
		slog.String("suffix", k.KeySuffix),
		slog.Any("rights", k.Rights),
		slog.Bool("paused", k.Off()),
	)
}

// TokenPurpose names what a one-time token unlocks. Values outside the
// constants are app-defined.
type TokenPurpose string

// One-time token purposes.
const (
	PurposeSetup  TokenPurpose = "setup"
	PurposeInvite TokenPurpose = "invite"
	// PurposePasswordLink is a link by mail for a new password.
	PurposePasswordLink TokenPurpose = "password_link"
)

// OneTimeToken is the stored record of a single-use token.
type OneTimeToken struct {
	CreatedAt time.Time
	ExpiresAt time.Time
	ID        string // 128-bit random hex; the handle a listed token is withdrawn by
	Hash      Hash   `json:"-"`
	Purpose   TokenPurpose
	// Rights are what the account a PurposeInvite token creates may do; nil
	// for every other purpose.
	Rights []string
	// Username is the canonical name of the account a PurposeInvite token
	// creates, and the address a PurposePasswordLink went to; empty for every
	// other purpose.
	Username string
	// IssuedByKey is the API key whose principal issued this invite; 0 when
	// a session or an out-of-band actor issued it. A key-issued token
	// expires no later than that key, dies with it, and is re-checked
	// against it when used.
	IssuedByKey int64
	// IssuedByUser is the user who issued this invite, or whose key did.
	IssuedByUser int64
	// UserID is the account a PurposePasswordLink is for, and Generation its
	// RecoveryGeneration as the link was made: the link is good only while that
	// one is stored. 0 for every other purpose.
	UserID     int64
	Generation uint64
	// Mailed is whether a PurposeInvite token went to Username by mail and to nobody
	// else, so whoever has it has that mailbox.
	Mailed bool
}

// Clone returns a deep copy.
func (t OneTimeToken) Clone() OneTimeToken {
	t.Rights = slices.Clone(t.Rights)
	return t
}

// LogValue emits the ID, purpose, issuer key and expiry, never Hash.
func (t OneTimeToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", t.ID),
		slog.String("purpose", string(t.Purpose)),
		slog.Int64("issued_by_key", t.IssuedByKey),
		slog.Int64("issued_by_user", t.IssuedByUser),
		slog.Int64("user_id", t.UserID),
		slog.Time("expires_at", t.ExpiresAt),
	)
}

// NewOneTimeToken mints a 256-bit token expiring ttl after now, with a
// fresh ID. Store only the record; hand out only the plaintext.
// IssuedByKey, Rights, Username, UserID and Generation are left for the issuer to set.
func NewOneTimeToken(purpose TokenPurpose, ttl time.Duration, now time.Time) (plaintext masked.Secret, rec OneTimeToken) {
	plaintext, hash := GenerateOpaqueToken()
	return plaintext, OneTimeToken{
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		ID:        generateRandomHex(16),
		Hash:      hash,
		Purpose:   purpose,
	}
}

// TOTP is a user's authenticator-app record, one per user. Sealed is the
// secret sealed with sealed.Sealer.SealAtRest for the purpose "access/totp:" and the
// user's ID, so a record copied onto another user's row does not open.
// LastStep is the highest time step accepted, which no later code may
// reuse.
type TOTP struct {
	CreatedAt time.Time
	Sealed    string `json:"-"`
	UserID    int64
	LastStep  int64
}

// LogValue emits the user, creation time and last step, never Sealed.
func (t TOTP) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int64("user_id", t.UserID),
		slog.Time("created_at", t.CreatedAt),
		slog.Int64("last_step", t.LastStep),
	)
}

// RecoveryCode is a user's saved recovery code, one per user, stored only
// as the password hasher's salted hash (NIST SP 800-63B-4 §4.2.1.1).
type RecoveryCode struct {
	CreatedAt time.Time
	Hash      Hash `json:"-"`
	UserID    int64
}

// LogValue emits the user and creation time, never Hash.
func (c RecoveryCode) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int64("user_id", c.UserID),
		slog.Time("created_at", c.CreatedAt),
	)
}

// TemporaryPassword is a single-use password an admin issued on the admin
// channel, one per user, kept apart from [User.PasswordHash], so a store
// that drops it fails closed. Dormant marks one issued while the user's
// local methods were dormant, whose one use is the admin link.
type TemporaryPassword struct {
	CreatedAt time.Time
	ExpiresAt time.Time
	Hash      Hash `json:"-"`
	UserID    int64
	// GivenBy is the user who gave it in the app, and 0 for the server's own.
	// It works only while that user may still give UserID one.
	GivenBy int64
	// GivenUnder is that user's [User.GrantGeneration] at the time.
	GivenUnder uint64
	Dormant    bool
}

// LogValue emits every field but Hash.
func (p TemporaryPassword) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int64("user_id", p.UserID),
		slog.Int64("given_by", p.GivenBy),
		slog.Bool("dormant", p.Dormant),
		slog.Time("created_at", p.CreatedAt),
		slog.Time("expires_at", p.ExpiresAt),
	)
}
