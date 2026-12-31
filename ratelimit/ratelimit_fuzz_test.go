package ratelimit

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
)

func addr6(hi, lo uint64) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], hi)
	binary.BigEndian.PutUint64(b[8:], lo)
	return netip.AddrFrom16(b)
}

func FuzzIPKey(f *testing.F) {
	f.Add(uint64(0x20010db800000000), uint64(1), uint64(0xffffffffffffffff), uint64(0x20010db800000001), uint32(0xc0000201))
	f.Add(uint64(0), uint64(0x0000ffffc0000201), uint64(2), uint64(1), uint32(0))
	f.Add(uint64(0xfe80000000000000), uint64(0), uint64(0), uint64(0xfe80000000000000), uint32(0xffffffff))
	f.Fuzz(func(t *testing.T, hi, lo, lo2, hi2 uint64, v4 uint32) {
		a, b := addr6(hi, lo), addr6(hi, lo2)
		// ::ffff:0:0/96 lies inside ::/64 but keys as IPv4.
		if !a.Is4In6() && !b.Is4In6() && IPKey(a).bucket(64) != IPKey(b).bucket(64) {
			t.Errorf("%v and %v share a /64 but key apart", a, b)
		}
		if c := addr6(hi2, lo); hi != hi2 && IPKey(a).bucket(64) == IPKey(c).bucket(64) {
			t.Errorf("%v and %v are in distinct /64s but share a key", a, c)
		}
		var four [4]byte
		binary.BigEndian.PutUint32(four[:], v4)
		plain := netip.AddrFrom4(four)
		mapped := netip.AddrFrom16(plain.As16())
		if IPKey(mapped) != IPKey(plain) || IPKey(mapped).bucket(64) != plain {
			t.Errorf("4in6 %v keys apart from %v", mapped, plain)
		}
	})
}

func FuzzAccountKey(f *testing.F) {
	for _, s := range []string{"admin", "ＡｄＭｉＮ", "Müller", "straße", "a b", "", " ", "\x00", "日本語", strings.Repeat("é", 300), strings.Repeat("a", 257) + " "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		k := NameKey(s)
		canonical, err := access.NormalizeUsername(s)
		if err != nil {
			if k != accountOf(true, s[:min(len(s), maxRawAccountKey)]) {
				t.Fatalf("NameKey(refused %q) = %+v, want its raw bytes capped at 256", s, k)
			}
			return
		}
		if k != accountOf(false, canonical) {
			t.Fatalf("NameKey(%q) = %+v, want canonical %q", s, k, canonical)
		}
		for _, v := range []string{canonical, strings.ToUpper(s), strings.ToLower(s)} {
			if c, err := access.NormalizeUsername(v); err == nil && c == canonical && NameKey(v) != k {
				t.Errorf("%q and %q normalise equal but key apart", s, v)
			}
		}
	})
}

// FuzzAccountKeys checks on any text and user ID that no two kinds of key share one, that
// an identity's key is its issuer and subject and never their concatenation, and that two
// users share a key only when they are one.
func FuzzAccountKeys(f *testing.F) {
	for _, s := range []string{"admin", "a b", "", "\x00", strings.Repeat("a", 257) + " "} {
		f.Add(s, s, int64(len(s)), int64(1))
	}
	f.Add("https://a.example", "bc", int64(0), int64(-1))
	f.Fuzz(func(t *testing.T, a, b string, u, v int64) {
		same := func(issuer, subject string) Account {
			return IdentityKey(access.OIDCIdentity{Issuer: issuer, Subject: subject})
		}
		if (u == v) != (UserKey(u) == UserKey(v)) || (u == v) != (StepKey(u) == StepKey(v)) {
			t.Fatalf("the users %d and %d share a key, or one user has two", u, v)
		}
		kinds := []Account{UserKey(u), StepKey(u), NameKey(a), StepNameKey(a), same(a, b)}
		for i, k := range kinds {
			if k.isZero() || slices.Contains(kinds[:i], k) {
				t.Fatalf("for %q, %q and user %d the kinds of key are %+v, want five that differ", a, b, u, kinds)
			}
		}
		if a != "" && same(a, b) == same(a[:len(a)-1], a[len(a)-1:]+b) {
			t.Fatalf("the identities %q, %q and another split of the same bytes share a key", a, b)
		}
	})
}
