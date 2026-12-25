// Command passkeys is an app on account and accesshttp that wires passkeys
// alone.
package main

import (
	"context"
	"log"

	"github.com/cplieger/access/account"
	"github.com/cplieger/access/account/testdata/links/internal/mount"
	"github.com/cplieger/access/webauthn"
)

func main() {
	rp, err := webauthn.New(webauthn.RPConfig{ID: "app.example", DisplayName: "Example"})
	if err != nil {
		log.Fatal(err)
	}
	passkeys := webauthn.Method(func() *webauthn.RelyingParty { return rp })
	log.Fatal(mount.Serve(context.Background(), passkeys, account.OIDCMethod{}, account.TOTPConfig{}))
}
