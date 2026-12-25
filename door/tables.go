package door

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
)

// The accounts file. People, keys and the log are kept by every update;
// sessions and codes may be emptied by one.

type grant struct {
	Admin bool     `json:"admin,omitempty"`
	Names []string `json:"names,omitempty"`
	Grave []string `json:"grave,omitempty"`
}

func (g grant) rights() rights.Grant {
	return rights.Grant{Admin: g.Admin, Names: g.Names, GraveNames: g.Grave}
}

func (g grant) all() []string { return append(append([]string{}, g.Names...), g.Grave...) }

// maker is who made something: a person, a key of theirs, or, when both are
// zero, a command on the server.
type maker struct {
	Person int64 `json:"person,omitempty"`
	Key    int64 `json:"key,omitempty"`
}

type person struct {
	Name  string `json:"name"`
	Shown string `json:"shown"`
	Grant grant  `json:"grant"`
	Off   bool   `json:"off,omitempty"`
	// Asleep since a restore, until somebody wakes them.
	Asleep   bool   `json:"asleep,omitempty"`
	Password string `json:"password,omitempty"` // empty until they joined
	// Authenticator is the secret of their authenticator app, sealed; Step
	// is the last one whose code was used, so no code works twice.
	Authenticator string `json:"authenticator,omitempty"`
	Step          int64  `json:"step,omitempty"`
	// Saved is the digest of the recovery code they keep.
	Saved []byte `json:"saved,omitempty"`
	// Service is who they are at the login service.
	Service identity `json:"service,omitzero"`
	// Handle names them to a passkey; it never changes and says nothing.
	Handle []byte `json:"handle"`
	// Browsers goes up when the browsers known for them are forgotten.
	Browsers int       `json:"browsers,omitempty"`
	MadeBy   maker     `json:"made_by"`
	Made     time.Time `json:"made"`
	Revision int       `json:"revision"`
}

// key is what one program may do. Its number stands for the program and stays
// when the secret changes: apps store it with what is the program's.
type key struct {
	Person int64  `json:"person"`
	Name   string `json:"name"` // once in the whole app
	// Secrets are what the program sends: the newest first, two at most.
	Secrets []secret  `json:"secrets"`
	Grant   grant     `json:"grant"`
	Off     bool      `json:"off,omitempty"`
	Asleep  bool      `json:"asleep,omitempty"`
	Ends    time.Time `json:"ends"` // zero: it does not end
	// Above is the key it came from, before it that one's, and so on. It ends
	// with them and never holds more than the first of them.
	Above    []int64   `json:"above,omitempty"`
	MadeBy   maker     `json:"made_by"`
	Made     time.Time `json:"made"`
	Revision int       `json:"revision"`
}

type secret struct {
	Hash string    `json:"hash"`
	Hint string    `json:"hint"`
	Made time.Time `json:"made"`
	Ends time.Time `json:"ends"` // zero: with its key
	Used time.Time `json:"used"` // zero: never
	From string    `json:"from,omitempty"`
}

func (s *secret) over(now time.Time) bool { return !s.Ends.IsZero() && !now.Before(s.Ends) }

// secret is the one with a hash that still counts, nil when there is none.
func (k *key) secret(hash string, now time.Time) *secret {
	for i := range k.Secrets {
		if s := &k.Secrets[i]; s.Hash == hash && !s.over(now) {
			return s
		}
	}
	return nil
}

type session struct {
	Person   int64     `json:"person"`
	Hash     string    `json:"hash"`
	SignedIn time.Time `json:"signed_in"`
	// Seen is when somebody last did something, From where that was.
	Seen time.Time `json:"seen"`
	From string    `json:"from,omitempty"`
	// Sure is when the person last proved once more, while signed in, who
	// they are.
	Sure    time.Time `json:"sure"`
	Browser string    `json:"browser,omitempty"`
}

// from is where the session was last used, the zero Addr when that could not
// be told.
func (e *session) from() netip.Addr {
	a, _ := netip.ParseAddr(e.From)
	return a
}

// passkey is a WebAuthn credential record.
type passkey struct {
	Person     int64     `json:"person"`
	Credential []byte    `json:"credential"`
	Key        []byte    `json:"key"`
	Model      []byte    `json:"model"`
	Count      uint32    `json:"count"`
	Flags      uint8     `json:"flags"`
	Site       string    `json:"site"`
	Transport  string    `json:"transport,omitempty"`
	Name       string    `json:"name"`
	Made       time.Time `json:"made"`
	Used       time.Time `json:"used"`
}

// ends is when a row may go.
type ends struct {
	At time.Time `json:"at"`
}

// code is a one-time code, stored under its digest.
type code struct {
	Person int64 `json:"person"`
	// Whole: it replaces the second factor too, not only the password.
	Whole bool `json:"whole,omitempty"`
	// Tries counts the second factors typed beside it.
	Tries int `json:"tries,omitempty"`
	// Doing is the permission its maker used; it must still allow it when
	// the code is typed.
	Doing  string    `json:"doing"`
	MadeBy maker     `json:"made_by"`
	Ends   time.Time `json:"ends"`
}

type entry struct {
	When   time.Time `json:"when"`
	From   string    `json:"from,omitempty"` // of a sign-in
	What   string    `json:"what"`
	By     maker     `json:"by"`
	Person int64     `json:"person,omitempty"` // whom it is about
	Key    int64     `json:"key,omitempty"`
	Name   string    `json:"name,omitempty"` // of that person or key, as it was then
	// Who acted, as they were called then: a number says nothing once its
	// owner is gone.
	ByName string `json:"by_name,omitempty"`
	ByKey  string `json:"by_key,omitempty"`
	// Permissions somebody or a key got or lost by it.
	Gained []string `json:"gained,omitempty"`
	Lost   []string `json:"lost,omitempty"`
	// Whose key it was before somebody took it over.
	WasPerson int64  `json:"was_person,omitempty"`
	WasName   string `json:"was_name,omitempty"`
}

var (
	schema  = bolttable.Must(bolttable.NewSchema("access"))
	kept    = bolttable.Must(schema.Namespace("kept", bolttable.NamespaceOptions{ID: "access"}))
	passing = bolttable.Must(schema.Namespace("passing", bolttable.NamespaceOptions{ID: "access.passing", Clearable: true}))

	people   = table[int64, person](kept, "people", bolttable.Int64Key{})
	keys     = table[int64, key](kept, "keys", bolttable.Int64Key{})
	entries  = table[uint64, entry](kept, "log", bolttable.Uint64Key{})
	passkeys = table[int64, passkey](kept, "passkeys", bolttable.Int64Key{})
	spent    = table[[]byte, ends](passing, "spent", bolttable.BytesKey{}) // passkey answers already used
	counts   = table[[]byte, count](passing, "counts", bolttable.BytesKey{})
	sessions = table[int64, session](passing, "sessions", bolttable.Int64Key{})
	codes    = table[[]byte, code](passing, "codes", bolttable.BytesKey{})
	untold   = table[int64, news](passing, "news", bolttable.Int64Key{}) // what the app has not taken yet

	peopleByName    = index(people, "name", true, func(p *person) [][]byte { return one([]byte(p.Name)) })
	peopleByService = index(people, "service", true, func(p *person) [][]byte { return p.Service.key() })
	keysByHash      = index(keys, "hash", true, func(k *key) [][]byte {
		out := make([][]byte, 0, len(k.Secrets))
		for i := range k.Secrets {
			out = append(out, []byte(k.Secrets[i].Hash))
		}
		return out
	})
	keysByPerson = index(keys, "person", false, func(k *key) [][]byte { return one(number(k.Person)) })
	keysByAbove  = index(keys, "above", false, func(k *key) [][]byte {
		out := make([][]byte, 0, len(k.Above))
		for _, id := range k.Above {
			out = append(out, number(id))
		}
		return out
	})
	passkeysByCredential = index(passkeys, "credential", true, func(k *passkey) [][]byte { return one(k.Credential) })
	passkeysByPerson     = index(passkeys, "person", false, func(k *passkey) [][]byte { return one(number(k.Person)) })
	sessionsByHash       = index(sessions, "hash", true, func(s *session) [][]byte { return one([]byte(s.Hash)) })
	sessionsByPerson     = index(sessions, "person", false, func(s *session) [][]byte { return one(number(s.Person)) })
	codesByPerson        = index(codes, "person", false, func(c *code) [][]byte { return one(number(c.Person)) })
)

// A key's name is taken once in the whole app. Nothing is looked up by it.
var _ = index(keys, "name", true, func(k *key) [][]byte { return one([]byte(k.Name)) })

func table[K, V any](ns *bolttable.Namespace, name string, k bolttable.KeyCodec[K]) *bolttable.Table[K, V] {
	return bolttable.Must(bolttable.DefineTable(ns, name, k, bolttable.JSON[V](), bolttable.TableOptions{ID: "access." + name}))
}

func index[K, V any](t *bolttable.Table[K, V], name string, unique bool, keysOf func(*V) [][]byte) *bolttable.Index[K, V] {
	return bolttable.Must(bolttable.DefineIndex(t, name, bolttable.IndexOptions{Unique: unique, Revision: "1"}, func(_ K, v *V) ([]bolttable.Entry, error) {
		all := keysOf(v)
		out := make([]bolttable.Entry, 0, len(all))
		for _, k := range all {
			out = append(out, bolttable.Entry{Key: k})
		}
		return out, nil
	}))
}

func one(k []byte) [][]byte { return [][]byte{k} }

func number(id int64) []byte { return binary.BigEndian.AppendUint64(nil, uint64(id)) } //nolint:gosec // never negative

// find is the row a unique index holds under k.
func find[K, V any](r *bolttable.ReadTx, ix *bolttable.Index[K, V], k []byte) (id K, v V, found bool, err error) {
	if len(k) == 0 {
		return id, v, false, nil
	}
	hit, found, err := ix.Lookup(r, k)
	if err != nil || !found {
		return id, v, false, err
	}
	v, found, err = ix.Row(r, hit)
	return hit.RowKey, v, found, err
}

// under is the key of every row a non-unique index holds under k.
func under[K, V any](r *bolttable.ReadTx, ix *bolttable.Index[K, V], k []byte) (ids []K, err error) {
	err = ix.Scan(r, bolttable.Exact(k), func(hit bolttable.IndexHit[K]) (bool, error) {
		ids = append(ids, hit.RowKey)
		return true, nil
	})
	return ids, err
}
