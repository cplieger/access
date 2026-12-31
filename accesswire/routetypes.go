package accesswire

import (
	"reflect"

	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/httpwire"
)

// The types below describe the paths, queries and headers of access's routes
// to httpwire. access's own handlers read them, so nothing decodes into them:
// a test holds each to the type accesshttp declares.

// pageLimit is the entries of one page of the security log.
type pageLimit int64

func (pageLimit) Range() (lo, hi int64) { return 1, account.MaxLogPage }

// hexID is a session's or an invite's ID.
type hexID string

func (hexID) Bytes() (lo, hi int) { return 32, 32 }

// ceremonyID names the begun ceremony a passkey finish completes.
type ceremonyID string

func (ceremonyID) Bytes() (lo, hi int) { return 1, 4096 }

// providerText is a value an identity provider sends on its redirect.
type providerText string

func (providerText) Bytes() (lo, hi int) { return 0, 8192 }

// eventKind is a kind of the security log, access's own or the app's.
type eventKind string

func (eventKind) Bytes() (lo, hi int) { return 1, 128 }

// LogOrder is an order of the security log: "-seq", the newest first, or "seq".
// An app registers it with wiregen.StringEnum, so that its document names both.
type LogOrder string

// Bytes is how long an order is.
func (LogOrder) Bytes() (lo, hi int) { return 3, 4 }

// Values are both orders.
func (LogOrder) Values() []string { return httpwire.Orders("-seq") }

type eventKinds []eventKind

func (eventKinds) Count() (lo, hi int) { return 0, 128 }

type (
	numberParams struct {
		ID accesshttp.Number `json:"id"`
	}
	hexParams struct {
		ID hexID `json:"id"`
	}
	ceremonyHeaders struct {
		Ceremony ceremonyID `header:"X-Auth-Ceremony"`
	}
	trustHeaders struct {
		TrustedDevice bool `header:"X-Auth-Trusted-Device,omitempty"`
	}
	ceremonyTrustHeaders struct {
		Ceremony      ceremonyID `header:"X-Auth-Ceremony"`
		TrustedDevice bool       `header:"X-Auth-Trusted-Device,omitempty"`
	}
	callbackQuery struct {
		State providerText `json:"state"`
		Code  providerText `json:"code,omitempty"`
		Error providerText `json:"error,omitempty"`
	}
	readinessQuery struct {
		Mode account.SSOModeName `json:"mode"`
	}
	activityQuery struct {
		Kind    eventKinds        `json:"kind,omitempty"`
		Sort    LogOrder          `json:"sort,omitempty"`
		SeqFrom accesshttp.Number `json:"seq_from,omitempty"`
		SeqTo   accesshttp.Number `json:"seq_to,omitempty"`
		Limit   pageLimit         `json:"limit,omitempty"`
	}
	securityLogQuery struct {
		Kind     eventKinds        `json:"kind,omitempty"`
		Sort     LogOrder          `json:"sort,omitempty"`
		User     accesshttp.Number `json:"user,omitempty"`
		Actor    accesshttp.Number `json:"actor,omitempty"`
		ActorKey accesshttp.Number `json:"actor_key,omitempty"`
		SeqFrom  accesshttp.Number `json:"seq_from,omitempty"`
		SeqTo    accesshttp.Number `json:"seq_to,omitempty"`
		Limit    pageLimit         `json:"limit,omitempty"`
	}
)

// queries is the description of each query accesshttp declares.
var queries = map[reflect.Type]reflect.Type{
	reflect.TypeFor[accesshttp.OIDCCallbackQuery]():     reflect.TypeFor[callbackQuery](),
	reflect.TypeFor[accesshttp.SSOReadinessQuery]():     reflect.TypeFor[readinessQuery](),
	reflect.TypeFor[accesshttp.AdminSecurityLogQuery](): reflect.TypeFor[securityLogQuery](),
	reflect.TypeFor[accesshttp.ActivityQuery]():         reflect.TypeFor[activityQuery](),
}

// signalNames is the standard that names the members of the signals.
const signalNames = "WebAuthn Level 3, section 5.1.10"

// PasskeySignals is what the browser's Signal API is told about a person's
// passkeys (WebAuthn L3 §5.1.10). It describes accesshttp.Signals, which
// crosses as access wrote it.
type PasskeySignals struct {
	CurrentUserDetails     PasskeySignalUser     `json:"currentUserDetails"`
	AllAcceptedCredentials PasskeySignalAccepted `json:"allAcceptedCredentials"`
}

// ForeignNames names the standard whose names the members have, for the
// generator of an app, which refuses every other name that is not ours.
func (PasskeySignals) ForeignNames() string { return signalNames }

// PasskeySignalUser are the names a passkey shows.
type PasskeySignalUser struct {
	RPID        string `json:"rpId"`
	UserID      string `json:"userId"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

// ForeignNames is as [PasskeySignals.ForeignNames].
func (PasskeySignalUser) ForeignNames() string { return signalNames }

// PasskeySignalAccepted are the passkeys the app still takes.
type PasskeySignalAccepted struct {
	RPID                     string   `json:"rpId"`
	UserID                   string   `json:"userId"`
	AllAcceptedCredentialIDs []string `json:"allAcceptedCredentialIds"`
}

// ForeignNames is as [PasskeySignals.ForeignNames].
func (PasskeySignalAccepted) ForeignNames() string { return signalNames }

// responses is the description of each answer whose Go type says nothing of
// its members.
var responses = map[reflect.Type]reflect.Type{
	reflect.TypeFor[accesshttp.Signals](): reflect.TypeFor[PasskeySignals](),
}
