// Package apiwalk is the case list account's API walk runs on: each name
// in the first block is a value a caller hands in holding an identity, or a
// wiring type on the surface, and is reported; each in the second is not.
package apiwalk

import (
	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// TakesIdentity is reported.
func TakesIdentity(access.OIDCIdentity) {}

// Outer holds an identity two levels down.
type Outer struct{ Mid Middle }

// Middle holds an identity.
type Middle struct{ ID access.OIDCIdentity }

// TakesNested is reported.
func TakesNested(Outer) {}

// ReturnsWiring is reported.
func ReturnsWiring() wiring.OIDCFlow { return wiring.OIDCFlow{} }

// Config has a func field answering an identity, which account would hold.
type Config struct{ Lookup func() access.OIDCIdentity }

// New is reported.
func New(Config) {}

// Resolver is implemented by the caller, so its results are handed in.
type Resolver interface{ Resolve() access.OIDCIdentity }

// WithResolver is reported.
func WithResolver(Resolver) {}

// Service is the operations' receiver.
type Service struct{}

// Link is reported.
func (*Service) Link(access.OIDCIdentity) {}

// Handler is reported: its caller hands the identity in by calling it.
func (*Service) Handler() func(access.OIDCIdentity) { return nil }

// Holder has fields that are reported.
type Holder struct {
	OnClaims func(wiring.OIDCClaims)
	Flow     wiring.OIDCFlow
}

// TakesPrincipal is not reported: an identity reached through access.User
// is re-read from the store.
func TakesPrincipal(access.Principal) {}

// Hooks has a func field taking an identity, which account hands out.
type Hooks struct{ OnLink func(access.OIDCIdentity) }

// WithHooks is not reported.
func WithHooks(Hooks) {}

// TakesCarriers is not reported.
func TakesCarriers(wiring.Passkeys, wiring.OIDC) {}

// ReturnsIdentity is not reported.
func ReturnsIdentity() access.OIDCIdentity { return access.OIDCIdentity{} }

// Store is the caller's store, skipped with every interface it embeds.
type Store interface{ Tx }

// Tx answers stored identities.
type Tx interface {
	IdentityOf(userID int64) access.OIDCIdentity
}

// Open is not reported.
func Open(Store) {}
