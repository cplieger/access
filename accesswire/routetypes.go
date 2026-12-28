package accesswire

import (
	"reflect"

	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/account"
)

// The types below describe the paths, queries and headers of access's routes
// to httpwire. access's own handlers read them, so nothing decodes into them:
// a test holds each to the type accesshttp declares.

// number is a stored item's number, a positive decimal. access's handlers take
// any int64; no store gives a number a browser could not hold exactly.
type number int64

func (number) Range() (lo, hi int64) { return 1, 1<<53 - 1 }

// pageLimit is the entries of one page of the security log.
type pageLimit int64

func (pageLimit) Range() (lo, hi int64) { return 1, account.MaxLogPage }

// hexID is a session's or an invite's ID.
type hexID string

func (hexID) Bytes() (lo, hi int) { return 32, 32 }

// Pattern is the ID's form.
func (hexID) Pattern() string { return "^[0-9a-f]{32}$" }

// ceremonyID names the begun ceremony a passkey finish completes.
type ceremonyID string

func (ceremonyID) Bytes() (lo, hi int) { return 1, 4096 }

// providerText is a value an identity provider sends on its redirect.
type providerText string

func (providerText) Bytes() (lo, hi int) { return 0, 8192 }

type ssoMode string

func (ssoMode) Bytes() (lo, hi int) { return 0, 32 }

func (ssoMode) Values() []string {
	return []string{string(account.SSONameAlongside), string(account.SSONameForLinked), string(account.SSONameOnly)}
}

// eventKind is a kind of the security log, access's own or the app's.
type eventKind string

func (eventKind) Bytes() (lo, hi int) { return 1, 128 }

type eventKinds []eventKind

func (eventKinds) Count() (lo, hi int) { return 0, 128 }

type (
	numberParams struct {
		ID number `json:"id"`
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
	usersQuery struct {
		Key number `json:"key,omitempty"`
	}
	readinessQuery struct {
		Mode ssoMode `json:"mode"`
	}
	securityLogQuery struct {
		Kinds       eventKinds `json:"kinds,omitempty"`
		User        number     `json:"user,omitempty"`
		Actor       number     `json:"actor,omitempty"`
		ActorKey    number     `json:"actor_key,omitempty"`
		After       number     `json:"after,omitempty"`
		Before      number     `json:"before,omitempty"`
		Limit       pageLimit  `json:"limit,omitempty"`
		OldestFirst bool       `json:"oldest_first,omitempty"`
	}
)

// queries is the description of each query accesshttp declares.
var queries = map[reflect.Type]reflect.Type{
	reflect.TypeFor[accesshttp.OIDCCallbackQuery]():     reflect.TypeFor[callbackQuery](),
	reflect.TypeFor[accesshttp.AdminUsersQuery]():       reflect.TypeFor[usersQuery](),
	reflect.TypeFor[accesshttp.SSOReadinessQuery]():     reflect.TypeFor[readinessQuery](),
	reflect.TypeFor[accesshttp.AdminSecurityLogQuery](): reflect.TypeFor[securityLogQuery](),
}
