package account_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sealed/v2"
)

// The standard's rule 1.17 holds failure counts across a restart: the key
// that names failure records is stored, sealed at rest on the key file's
// Sealer (go/sealed's README, "Values": keep stored values on the key
// file's Sealer), so a second Service over the same store names alice's
// records alike and reads the count the first one took.
func TestFailureKeyIsStoredSealedAtRest(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	passwordOwner(t, p, "root")
	passwordUser(t, p.mem, p.hasher, "alice", goodPassword) // the sweep prunes the records of a name that is no user
	key := storedFailureKey(t, p.mem, p.cfg.Sealer)
	if len(key) != 32 {
		t.Fatalf("the stored failure key opens to %d bytes, want 32", len(key))
	}
	p.failN(t, localClient, "alice", 3)
	before := account.FailureName(p.svc, "alice")
	if err := p.svc.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	again, err := account.New(t.Context(), otherProcess(t, p.cfg))
	if err != nil {
		t.Fatalf("New over the same store: %v", err)
	}
	t.Cleanup(func() { _ = again.Shutdown(context.Background()) })
	if got := storedFailureKey(t, p.mem, p.cfg.Sealer); string(got) != string(key) {
		t.Error("a restart replaced the stored failure key")
	}
	if got := account.FailureName(again, "alice"); got != before {
		t.Errorf("FailureName after a restart = %s, want %s", got, before)
	}
	if rec, found := record(t, p.mem, again, "alice", false); !found || rec.Count != 3 {
		t.Errorf("alice's record after a restart = %+v, %t; want count 3", rec, found)
	}
}

// go/sealed's docs/key-file.md, "Opening and creating": a Sealer of a key
// file opened before Create holds no key and answers ErrNoKey, so New,
// which reads the stored failure key first, refuses it naming the field.
func TestNewRefusesANilOrKeylessSealer(t *testing.T) {
	t.Parallel()
	base := newFixture(t, options{}).cfg
	for name, s := range map[string]*sealed.Sealer{"nil": nil, "keyless": new(sealed.Sealer)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := otherProcess(t, base)
			cfg.Sealer = s
			svc, err := account.New(t.Context(), cfg)
			if err == nil {
				_ = svc.Shutdown(t.Context())
				t.Fatal("New = nil error, want a refusal")
			}
			if !strings.Contains(err.Error(), "Config.Sealer") {
				t.Errorf("New = %v, want it to name Config.Sealer", err)
			}
			if name == "keyless" && !errors.Is(err, sealed.ErrNoKey) {
				t.Errorf("New = %v, want it to match sealed.ErrNoKey", err)
			}
		})
	}
}

// A stored failure key that opens under no key of the Sealer (go/sealed's
// ErrInvalid) is drawn again with one ERROR, as a lost key orphans every
// record (rule 1.17's reset): New starts, and the old record no longer
// names alice.
func TestUnopenableFailureKeyIsRedrawn(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	passwordOwner(t, p, "root")
	passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
	p.failN(t, localClient, "alice", 2)
	if _, found := record(t, p.mem, p.svc, "alice", false); !found {
		t.Fatal("alice's two failures left no record")
	}
	before := account.FailureName(p.svc, "alice")
	storeFailureKey(t, p.mem, sealed.NewEphemeral(), make([]byte, 32))
	logged := errorLogs(p.logs)
	again, err := account.New(t.Context(), otherProcess(t, p.cfg))
	if err != nil {
		t.Fatalf("New over an unopenable failure key = %v, want a Service", err)
	}
	t.Cleanup(func() { _ = again.Shutdown(context.Background()) })
	if n := errorLogs(p.logs) - logged; n != 1 {
		t.Errorf("New over an unopenable failure key logged %d ERROR records, want 1", n)
	}
	if key := storedFailureKey(t, p.mem, p.cfg.Sealer); len(key) != 32 {
		t.Errorf("the redrawn key opens to %d bytes, want 32", len(key))
	}
	if account.FailureName(again, "alice") == before {
		t.Error("the redrawn key names alice's records as the lost one did")
	}
	if _, found := record(t, p.mem, again, "alice", false); found {
		t.Error("a count survived the redrawn key")
	}
}

// The reset's ERROR names its cause: a stored failure key that opens under
// no key of Config.Sealer, or one that opens to another length than the 32
// bytes RFC 2104 section 3 asks of an HMAC-SHA-256 key.
func TestFailureKeyResetNamesItsCause(t *testing.T) {
	t.Parallel()
	const noKey, wrongLength = "opens under no key of Config.Sealer", "is 31 bytes, not 32"
	for name, tc := range map[string]struct {
		other     bool
		size      int
		want, not string
	}{
		"opens_under_no_key": {other: true, size: 32, want: noKey, not: wrongLength},
		"wrong_length":       {size: 31, want: wrongLength, not: noKey},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{})
			sealer := f.cfg.Sealer
			if tc.other {
				sealer = sealed.NewEphemeral()
			}
			storeFailureKey(t, f.mem, sealer, make([]byte, tc.size))
			again, err := account.New(t.Context(), otherProcess(t, f.cfg))
			if err != nil {
				t.Fatalf("New = %v, want a Service", err)
			}
			t.Cleanup(func() { _ = again.Shutdown(context.Background()) })
			if n := f.logs.CountMsg(tc.want); n != 1 {
				t.Errorf("New logged %q %d times, want once", tc.want, n)
			}
			if n := f.logs.CountMsg(tc.not); n != 0 {
				t.Errorf("New logged %q %d times, want never", tc.not, n)
			}
		})
	}
}
