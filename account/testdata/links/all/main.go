// Command all is an app on account and accesshttp that wires passkeys,
// single sign-on and authenticator-app codes.
package main

import (
	"context"
	"log"
	"os"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/account/testdata/links/internal/mount"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/webauthn"
)

func main() {
	ctx := context.Background()
	rp, err := webauthn.New(webauthn.RPConfig{ID: "app.example", DisplayName: "Example"})
	if err != nil {
		log.Fatal(err)
	}
	provider, err := oidc.NewProvider(ctx, oidc.Config{
		IssuerURL:    "https://id.example",
		ClientID:     "app",
		ClientSecret: access.NewSecret(os.Getenv("OIDC_CLIENT_SECRET")),
		RedirectURL:  "https://app.example/api/auth/oidc/callback",
		Name:         "Example ID",
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(mount.Serve(ctx,
		webauthn.Method(func() *webauthn.RelyingParty { return rp }),
		oidc.Method(func() *oidc.Provider { return provider }),
		account.TOTPConfig{Sealer: access.NewEphemeralSealer(), Issuer: "Example"}))
}
