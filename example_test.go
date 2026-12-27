package access_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
)

func ExampleHasher() {
	hasher, err := access.NewHasher(access.HasherConfig{})
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	hash, err := hasher.Hash(ctx, "correct horse battery staple")
	if err != nil {
		panic(err) // access.ErrHashBusy: the budget stayed full for the whole wait
	}
	ok, needsRehash, err := hasher.Verify(ctx, "correct horse battery staple", hash)
	fmt.Println(ok, needsRehash, err)
	// For an unknown username, verify against the zero Hash: it costs the same.
	ok, _, err = hasher.Verify(ctx, "correct horse battery staple", access.Hash{})
	fmt.Println(ok, err)
	// Output:
	// true false <nil>
	// false <nil>
}

func ExampleHashBudget() {
	// One budget per process, shared by every Hasher, bounds their memory together.
	budget, err := access.NewHashBudget(76 << 20)
	if err != nil {
		panic(err)
	}
	passwords, err := access.NewHasher(access.HasherConfig{Budget: budget})
	if err != nil {
		panic(err)
	}
	_ = passwords
	fmt.Println(budget.Capacity() / access.HashCost(access.DefaultArgon2Params()))
	// Output: 4
}

func ExampleValidatePasswordLength() {
	var pe *access.PasswordError
	if err := access.ValidatePasswordLength("short"); errors.As(err, &pe) {
		fmt.Println(pe.Reason, pe.Min)
	}
	fmt.Println(access.ValidatePasswordLength("correct horse battery staple"))
	// Output:
	// too_short 15
	// <nil>
}

func ExampleValidatePasswordContext() {
	pctx := access.PasswordContext{Username: "alice", ForbiddenWords: []string{"subflux"}}
	fmt.Println(access.ValidatePasswordContext("Alice2024!", pctx))
	fmt.Println(access.ValidatePasswordContext("my subflux library passphrase", pctx))
	// Output:
	// access: password refused: contains_username
	// <nil>
}

func ExampleGenerateSessionToken() {
	plaintext, hash := access.GenerateSessionToken()
	cookieValue := plaintext.Reveal() // reveal only into the cookie
	fmt.Println(plaintext, len(cookieValue) == 64, access.SessionHash(cookieValue).Equal(hash))
	// Output: [redacted] true true
}

func ExampleGenerateAPIKey() {
	key, err := access.GenerateAPIKey("ak_")
	if err != nil {
		panic(err)
	}
	shown := key.Plaintext.Reveal() // reveal only into the one-time display
	fmt.Println(key.Plaintext, shown[:3], len(key.Hash.Reveal()) == 64, key.DisplayPrefix == shown[:8], len(key.DisplaySuffix) == 4)
	// Output: [redacted] ak_ true true true
}

func ExampleVerifyAPIKey() {
	ctx := context.Background()
	store := accesstest.Direct(accesstest.NewMemStore())
	bot := &access.User{
		Username: "bot",
		Rights:   []string{access.RightView},
		Enabled:  true,
	}
	if err := store.CreateUser(ctx, bot); err != nil {
		panic(err)
	}

	generated, err := access.GenerateAPIKey("ak_")
	if err != nil {
		panic(err)
	}
	if err := store.CreateAPIKey(ctx, &access.Key{
		UserID:    bot.ID,
		KeyHash:   generated.Hash,
		KeyPrefix: generated.DisplayPrefix,
		KeySuffix: generated.DisplaySuffix,
		Label:     "ci",
	}); err != nil {
		panic(err)
	}

	key, err := access.VerifyAPIKey(ctx, store, generated.Plaintext.Reveal())
	fmt.Println(key != nil, err == nil)
	// Output: true true
}

func ExampleUser_May() {
	owner := &access.User{Owner: true}
	helper := &access.User{Rights: []string{access.RightView, "delete_subtitles"}}
	fmt.Println(owner.May("delete_subtitles"), helper.May("delete_subtitles"), helper.May(access.RightUsers))
	// Output: true true false
}

func ExampleValidateRedirectURI() {
	fmt.Println(access.ValidateRedirectURI("/dashboard"))
	fmt.Println(access.ValidateRedirectURI("https://evil.com"))
	// Output:
	// /dashboard
	// /
}
