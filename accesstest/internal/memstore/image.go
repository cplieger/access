package memstore

import (
	"maps"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// Image is a State's records, never its indexes, which hold process-local
// HashKeys and are rebuilt by FromImage.
type Image struct {
	Users           []access.User
	Sessions        []access.Session
	Passkeys        []access.PasskeyCredential
	Keys            []access.Key
	Tokens          []access.OneTimeToken
	TOTP            []access.TOTP
	Recovery        []access.RecoveryCode
	Temporary       []access.TemporaryPassword
	Failures        []account.FailureCount
	Log             []ClassImage
	Attributions    []access.KeyAttribution
	Policy          account.SessionPolicy
	LastUser        int64
	LastPasskey     int64
	LastKey         int64
	LastAttribution int64
	LastLog         uint64
	SSOMode         account.SSOMode
	SSOSet          bool
	PolicySet       bool
}

// ClassImage is one log class's entries and its Keep evictions.
type ClassImage struct {
	Class   account.LogClass
	Entries []account.LogEntry
	Evicted uint64
}

// Image returns s's records.
func (s *State) Image() *Image {
	img := &Image{
		Users: slices.Collect(maps.Values(s.Users)), Sessions: slices.Collect(maps.Values(s.Sessions)),
		Passkeys: slices.Collect(maps.Values(s.Passkeys)), Keys: slices.Collect(maps.Values(s.Keys)),
		Tokens: slices.Collect(maps.Values(s.Tokens)), TOTP: slices.Collect(maps.Values(s.TOTP)),
		Recovery: slices.Collect(maps.Values(s.Recovery)), Temporary: slices.Collect(maps.Values(s.Temporary)),
		Failures: slices.Collect(maps.Values(s.Failures)), Attributions: s.Attributions, Policy: s.Policy,
		LastUser: s.LastUser, LastPasskey: s.LastPasskey, LastKey: s.LastKey, LastAttribution: s.LastAttribution, LastLog: s.LastLog,
		SSOMode: s.SSOMode, SSOSet: s.SSOSet, PolicySet: s.PolicySet,
	}
	for class, l := range s.Log {
		img.Log = append(img.Log, ClassImage{Class: class, Entries: l.Entries, Evicted: l.Evicted})
	}
	return img
}

// FromImage returns the State holding img's records, every index rebuilt.
func FromImage(img *Image) *State {
	s := empty()
	tx := &Tx{S: s}
	for i := range img.Users {
		tx.putUser(&img.Users[i])
	}
	for i := range img.Sessions {
		sess := &img.Sessions[i]
		s.Sessions[sess.TokenHash.Key()], s.SessionIDs[sess.ID] = *sess, sess.TokenHash.Key()
	}
	for i := range img.Passkeys {
		p := &img.Passkeys[i]
		s.Passkeys[p.ID], s.CredIDs[string(p.CredentialID)] = *p, p.ID
	}
	for i := range img.Keys {
		tx.PutKey(&img.Keys[i])
	}
	for _, tok := range img.Tokens {
		s.Tokens[tok.Hash.Key()] = tok
	}
	for _, rec := range img.TOTP {
		s.TOTP[rec.UserID] = rec
	}
	for _, rec := range img.Recovery {
		s.Recovery[rec.UserID] = rec
	}
	for _, rec := range img.Temporary {
		s.Temporary[rec.UserID] = rec
	}
	for _, f := range img.Failures {
		s.Failures[f.FailureRef] = f
	}
	for _, l := range img.Log {
		s.Log[l.Class] = ClassLog{Entries: l.Entries, Evicted: l.Evicted}
	}
	s.Attributions, s.Policy = img.Attributions, img.Policy
	s.LastUser, s.LastPasskey, s.LastKey, s.LastAttribution, s.LastLog = img.LastUser, img.LastPasskey, img.LastKey, img.LastAttribution, img.LastLog
	s.SSOMode, s.SSOSet, s.PolicySet = img.SSOMode, img.SSOSet, img.PolicySet
	return s
}
