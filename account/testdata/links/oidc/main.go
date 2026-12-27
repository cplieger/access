// Command oidc is an app on account and accesshttp that wires single
// sign-on alone.
package main

import (
	"context"
	"log"
	"os"

	"github.com/cplieger/access/account"
	"github.com/cplieger/access/account/testdata/links/internal/mount"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/masked"
)

func main() {
	ctx := context.Background()
	provider, err := oidc.NewProvider(ctx, oidc.Config{
		IssuerURL:    "https://id.example",
		ClientID:     "app",
		ClientSecret: masked.NewSecret(os.Getenv("OIDC_CLIENT_SECRET")),
		RedirectURL:  "https://app.example/api/auth/oidc/callback",
		Name:         "Example ID",
	})
	if err != nil {
		log.Fatal(err)
	}
	sso := oidc.Method(func() *oidc.Provider { return provider })
	log.Fatal(mount.Serve(ctx, account.PasskeyMethod{}, sso, account.TOTPConfig{}))
}
