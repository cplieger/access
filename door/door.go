// Package door is an app's sign-in: who the people are, what each person and
// each API key may do, and how somebody gets in. It keeps them in a file of
// its own, beside the app's.
//
// An app opens a Door with its list of permissions, adds Calls to its own
// calls, and gives Guard to package api. Nothing else decides who may do
// what.
package door

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/bearer"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/puzzle"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
	"github.com/cplieger/go/core/sealed"
)

// How long things last. How long somebody stays signed in is a setting.
const (
	sureFor        = 10 * time.Minute // after a sign-in made once more, sensitive changes do not ask again
	codeLasts      = 24 * time.Hour
	oldSecretLasts = 24 * time.Hour // beside the new one of a key
	seenEvery      = time.Minute    // how exactly "last used" is kept
	logKeeps       = 10_000
	pastKeys       = 8 // how many keys can stand above one
)

// Options opens a Door.
type Options struct {
	// Path is the accounts file. A missing one is made, unless copies of it
	// are there: then it was lost, and Open says so.
	Path string
	// App names the app in its cookie and its keys: letters and digits.
	App string
	// Permissions is the app's list; access adds its own.
	Permissions []rights.Permission
	// Site is the https address people open the app under, such as
	// https://app.example.com or https://app.example.com:8443. Passkeys
	// belong to its name and work nowhere else, so changing the name loses
	// them. Empty, or with an IP address, there are none.
	Site string
	// Sealer seals what must be read again, such as the secrets of
	// authenticator apps. It comes from the app's key file, which lies apart
	// from the accounts file.
	Sealer *sealed.Sealer
	Log    *slog.Logger
	// Client reaches the login service; nil is an ordinary one.
	Client *http.Client
	// Ended, when set, hears after each save which sessions, keys and people
	// were signed out, withdrawn, removed or may do something else now, by
	// their numbers. What only ran out of time is left out. It must be quick.
	// With an error it hears the same again a minute later, also after a
	// crash; so it may hear something twice.
	Ended func(numbers []int64) error
	// SignedOut, when set, hears after each save that signed a person out
	// everywhere, also when no session was open any more: by hand, or because
	// their sign-in changed, or they were switched off or removed. except is
	// the session that stays, 0 for none. An app that sends messages to a
	// phone forgets every device of theirs but that one: a lost phone has
	// often no session left that Ended could name. It must be quick, and an
	// error does the same as with Ended.
	SignedOut func(person, except int64) error
	// Changes, when set, tells open pages that people or keys changed: the
	// kinds people and keys.
	Changes *api.Changes
	// Now is the clock, for tests.
	Now func() time.Time
}

// Door is an app's sign-in. Close it when the app stops.
type Door struct {
	db     *bolttable.DB
	list   *rights.List
	hasher *access.Hasher
	sealer *sealed.Sealer
	// passing seals what no restart or restore may outlive.
	passing *sealed.Sealer
	// nobody is the hash an unknown name is compared with, so that it
	// takes as long as a known one.
	nobody access.Hash
	cookie access.CookieConfig
	prefix string // of every key
	log    *slog.Logger
	ended  func([]int64) error
	out    func(person, except int64) error
	heard  heard
	// people and keys are the kinds of change, nil without Options.Changes.
	people, keys *api.Kind
	now          func() time.Time
	live         live
	begun        begun
	puzzles      *puzzle.Puzzles
	// home is the address a login service sends people back to.
	home    string
	rules   atomic.Pointer[rules]
	outward *http.Client
	// saving is held while settings are saved and taken into use. A sign-in
	// holds it for reading, so it is decided on settings that are in force.
	saving sync.RWMutex
	// passkeys is nil when there are none.
	passkeys *wiring.PasskeyOps
	ctx      context.Context
	stop     context.CancelFunc
	tidied   chan struct{}
}

// Open opens the accounts file and starts serving from it.
func Open(ctx context.Context, o Options) (*Door, error) {
	list, err := rights.NewList(o.Permissions...)
	if err != nil {
		return nil, err
	}
	d := &Door{
		list: list, log: o.Log, ended: o.Ended, out: o.SignedOut, now: o.Now, prefix: o.App + "_", tidied: make(chan struct{}),
		cookie: access.CookieConfig{Name: o.App, SameSite: http.SameSiteLaxMode},
	}
	if d.log == nil {
		d.log = slog.Default()
	}
	if d.now == nil {
		d.now = time.Now
	}
	if o.Changes != nil {
		d.people, d.keys = o.Changes.Kind("people", rights.PeopleRead), o.Changes.Kind("keys", rights.KeysManage)
	}
	if o.App == "" {
		return nil, errors.New("door: Options.App is empty")
	}
	if err = errors.Join(d.cookie.Validate(), access.ValidateKeyPrefix(d.prefix)); err != nil {
		return nil, fmt.Errorf("door: Options.App %q: %w", o.App, err)
	}
	if d.passkeys, err = passkeysFor(o.Site, o.App); err != nil {
		return nil, err
	}
	if o.Site != "" {
		at, bad := access.ParseOrigin(o.Site)
		if bad != nil {
			return nil, fmt.Errorf("door: Options.Site: %w", bad)
		}
		d.home = at.String()
	}
	d.outward = o.Client
	if o.Sealer == nil {
		return nil, errors.New("door: Options.Sealer is missing")
	}
	d.sealer, d.passing, d.puzzles = o.Sealer, sealed.NewEphemeral(), puzzle.New(d.now)
	if d.hasher, err = access.NewHasher(access.HasherConfig{}); err != nil {
		return nil, err
	}
	if d.nobody, err = d.hasher.Hash(ctx, rand.Text()); err != nil {
		return nil, err
	}
	d.db, err = bolttable.Open(ctx, o.Path, schema, storeOptions(d.sealer, d.log))
	if err != nil {
		return nil, fmt.Errorf("door: the accounts file: %w", err)
	}
	if err := errors.Join(d.sayAsleep(ctx), d.readRules(ctx)); err != nil {
		return nil, errors.Join(err, d.db.Close(ctx))
	}
	d.ctx, d.stop = context.WithCancel(context.Background())
	go d.tidyEveryMinute()
	return d, nil
}

// Close ends every connection's context and closes the file.
func (d *Door) Close() error {
	d.stop()
	<-d.tidied
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return d.db.Close(ctx)
}

// Permissions is the whole list, for api.Config.
func (d *Door) Permissions() []api.Permission {
	all := d.list.All()
	out := make([]api.Permission, 0, len(all))
	for _, p := range all {
		out = append(out, api.Permission{Name: p.Name, About: p.About, Grave: p.Grave, Fresh: p.Fresh, PeopleOnly: p.PeopleOnly})
	}
	return out
}

// caller is who sends a request: a session or a key, by its number, or the
// server. The zero caller is nobody.
type caller struct {
	session, key int64
	secret       string // the hash of what a key sent: another one may have replaced it since
	person       int64  // as admitted; stand reads it anew
	server       bool
	at           netip.Addr // of a browser; the zero one when it cannot be told
	unencrypted  bool       // anybody on the home network could read the request
	reads        bool       // the request only reads: it asks for no fresh sign-in
}

// What the server is called where a person's name would stand.
const serverName, serverShown = "server", "server command"

// standing is a caller as stored in one transaction.
type standing struct {
	rights.Actor
	caller
	id     int64 // the person; 0 for the server
	person person
	keyRow key
	sure   time.Time // until then a sensitive change does not ask for the sign-in
	ends   time.Time // then the session is over if nobody does anything
	seen   time.Time // when somebody last did
	left   bool      // it was last on a named network and is not now
}

// credential is the number of the session or key.
func (s *standing) credential() int64 { return max(s.session, s.key) }

func (s *standing) by() maker { return maker{Person: s.id, Key: s.key} }

// stand reads what c is now. Whoever has gone, has ended or is switched off
// gets api.SignInNeeded.
func (d *Door) stand(r *bolttable.ReadTx, c caller, now time.Time) (*standing, error) {
	s := &standing{caller: c}
	switch {
	case c.server:
		s.Actor = d.list.Server()
		return s, nil
	case c.key != 0:
		if err := s.readKey(r, now); err != nil {
			return nil, err
		}
	case c.session != 0:
		rules := d.rules.Load()
		rules.sayBlind(d.log, s.at)
		if err := s.readSession(r, rules, now); err != nil {
			return nil, err
		}
	default:
		return nil, api.Refuse(api.SignInNeeded, "")
	}
	p, found, err := people.Get(r, s.id)
	if err != nil {
		return nil, err
	}
	if !found || p.Off || p.Asleep {
		return nil, api.Refuse(api.SignInNeeded, "")
	}
	s.person = p
	if c.key != 0 {
		s.Actor = d.list.Key(s.keyRow.Grant.rights(), p.Grant.rights())
	} else {
		s.Actor = d.list.Person(p.Grant.rights())
	}
	return s, nil
}

func (s *standing) readKey(tx *bolttable.ReadTx, now time.Time) error {
	gone := api.Refuse(api.SignInNeeded, "This key does not exist, has ended or got another secret, is switched off, or sleeps since the accounts were restored.")
	k, found, err := keys.Get(tx, s.key)
	if err != nil {
		return err
	}
	sent := k.secret(s.secret, now)
	if !found || sent == nil {
		return gone
	}
	if on, err := k.on(tx, now); err != nil {
		return err
	} else if !on {
		return gone
	}
	s.keyRow, s.id, s.seen = k, k.Person, sent.Used
	return nil
}

// on reports whether a key works now: it, and none it came from, is switched
// off.
func (k *key) on(tx *bolttable.ReadTx, now time.Time) (bool, error) {
	if k.over(now) || k.Asleep || k.Off {
		return false, nil
	}
	off, err := k.offAbove(tx)
	return err == nil && !off, err
}

// offAbove reports whether a key that k came from is switched off, or gone.
func (k *key) offAbove(tx *bolttable.ReadTx) (bool, error) {
	for _, id := range k.Above {
		above, found, err := keys.Get(tx, id)
		if err != nil || !found || above.Off {
			return true, err
		}
	}
	return false, nil
}

func (s *standing) readSession(tx *bolttable.ReadTx, r *rules, now time.Time) error {
	e, found, err := sessions.Get(tx, s.session)
	if err != nil {
		return err
	}
	if !found || r.over(&e, s.at, now) {
		return api.Refuse(api.SignInNeeded, "")
	}
	s.id, s.seen, s.ends, s.sure = e.Person, e.Seen, r.ends(&e, s.at), e.Sure.Add(sureFor)
	s.left = r.near(e.from()) && !r.near(s.at)
	return nil
}

func (k *key) over(now time.Time) bool { return !k.Ends.IsZero() && !now.Before(k.Ends) }

// may is nil when s may do what need permits, now.
func (d *Door) may(s *standing, need string, now time.Time) error {
	if s.key != 0 && s.unencrypted && len(s.keyRow.Grant.Grave) > 0 {
		return api.Refuse(TooStrongForHTTP, "")
	}
	if need == api.SignedIn {
		return nil
	}
	if !s.Holds(need) {
		e := api.Refuse(api.PermissionNeeded, "You lack the permission named in detail.permission.")
		if s.key != 0 && d.list.Person(s.person.Grant.rights()).Holds(need) {
			e.Message = "This key lacks the permission named in detail.permission; the person it belongs to has it. Ask them to add it to this key."
		}
		e.Detail = map[string]any{detailPermission: need}
		return e
	}
	if p, _ := d.list.Lookup(need); p.Fresh && s.session != 0 && !s.reads && !now.Before(s.sure) {
		return api.Refuse(api.FreshSignInNeeded, "")
	}
	return nil
}

// Guard answers who sends r and refuses whoever may not do need. It is
// api.Config's Guard.
func (d *Door) Guard(r *http.Request, need string) (*api.Who, error) {
	if bearer.Mixed(r, d.cookie.CookieName()) {
		return nil, api.Refuse(TwoCredentials, "")
	}
	var lookUp func(*bolttable.ReadTx) (caller, error)
	if scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.EqualFold(scheme, "Bearer") {
		hash := access.APIKeyHash(strings.TrimSpace(token)).Reveal()
		lookUp = func(tx *bolttable.ReadTx) (caller, error) {
			id, _, _, err := find(tx, keysByHash, []byte(hash))
			return caller{key: id, secret: hash, unencrypted: api.Unencrypted(r)}, err
		}
	} else if token := d.cookie.ReadCookie(r); token != "" && !api.Unencrypted(r) {
		hash := access.SessionHash(token).Reveal()
		at, _ := api.ClientAddr(r)
		lookUp = func(tx *bolttable.ReadTx) (caller, error) {
			id, _, _, err := find(tx, sessionsByHash, []byte(hash))
			return caller{session: id, at: at, reads: r.Method == http.MethodGet || r.Method == http.MethodHead}, err
		}
	} else {
		lookUp = func(*bolttable.ReadTx) (caller, error) { return caller{}, nil }
	}
	return d.admit(r, lookUp, need)
}

// ServerGuard is the Guard for a listener only the app's own user on this
// machine can reach (api.API.For). Its caller is the server: it may do all
// an admin may, but nothing that is about a person's own sign-in.
func (d *Door) ServerGuard(r *http.Request, need string) (*api.Who, error) {
	return d.admit(r, func(*bolttable.ReadTx) (caller, error) { return caller{server: true}, nil }, need)
}

func (d *Door) admit(r *http.Request, find func(*bolttable.ReadTx) (caller, error), need string) (*api.Who, error) {
	ctx := r.Context()
	for {
		since, now := d.live.now(), d.now()
		s, err := d.admitted(ctx, find, need, now)
		if err != nil {
			return nil, err
		}
		if s.server {
			return d.who(d.ctx, s), nil
		}
		lives, ok := d.live.context(d.ctx, s.credential(), s.id, since)
		if !ok {
			continue // something ended meanwhile: read again
		}
		if s.key != 0 || s.left {
			d.used(ctx, r, s, now)
		}
		return d.who(lives, s), nil
	}
}

// admitted is the caller find names, if they may do need.
func (d *Door) admitted(ctx context.Context, find func(*bolttable.ReadTx) (caller, error), need string, now time.Time) (s *standing, err error) {
	err = d.db.View(ctx, func(tx *bolttable.ReadTx) (err error) {
		c, err := find(tx)
		if err != nil {
			return err
		}
		if c.session == 0 && c.key == 0 && !c.server {
			err = isSetUp(tx)
			if err != nil {
				return err
			}
		}
		if s, err = d.stand(tx, c, now); err != nil {
			return err
		}
		return d.may(s, need, now)
	})
	return s, err
}

func isSetUp(tx *bolttable.ReadTx) error {
	empty, err := noPeople(tx)
	if err == nil && empty {
		err = api.Refuse(NotSetUp, "")
	}
	return err
}

type callerKey struct{}

func (d *Door) who(lives context.Context, s *standing) *api.Who {
	c := s.caller
	c.person = s.id
	w := &api.Who{Context: context.WithValue(lives, callerKey{}, c)}
	switch {
	case s.server:
		w.ID, w.Name = serverName, serverShown
	case s.key != 0:
		w.ID, w.Name = fmt.Sprint("key:", s.key), s.keyRow.Name
	default:
		w.ID, w.Name = fmt.Sprint("person:", s.id), s.person.Name
	}
	w.Holds = d.holds(s.Actor)
	return w
}

func (d *Door) holds(a rights.Actor) []string {
	held := []string{}
	for _, p := range d.list.All() {
		if a.Holds(p.Name) {
			held = append(held, p.Name)
		}
	}
	return held
}

// callerOf is the caller a Guard of d admitted.
func callerOf(ctx context.Context) (caller, error) {
	if w := api.Caller(ctx); w != nil && w.Context != nil {
		if c, ok := w.Context.Value(callerKey{}).(caller); ok {
			return c, nil
		}
	}
	return caller{}, errors.New("door: the call was not admitted by this Door's Guard")
}

// PersonOf is the number of the person behind a call, also when a key of
// theirs sent it; 0 for the server and outside a call. An app stores it with
// what belongs to somebody.
func PersonOf(ctx context.Context) int64 {
	c, _ := callerOf(ctx)
	return c.person
}

// Check asks again, from inside a call, whether its caller may do need. It
// reads what is stored now: for a second permission, and before a grave step
// that comes long after the call began. For a fresh permission it asks for
// the sign-in also when the call only reads.
func (d *Door) Check(ctx context.Context, need string) error {
	c, err := callerOf(ctx)
	if err != nil {
		return err
	}
	c.reads = false
	return d.readFor(ctx, c, need, func(*bolttable.ReadTx, *standing) error { return nil })
}

// read runs fn on what is stored, for the caller, if they may do need.
func (d *Door) read(ctx context.Context, need string, fn func(*bolttable.ReadTx, *standing) error) error {
	c, err := callerOf(ctx)
	if err != nil {
		return err
	}
	return d.readFor(ctx, c, need, fn)
}

func (d *Door) readFor(ctx context.Context, c caller, need string, fn func(*bolttable.ReadTx, *standing) error) error {
	return d.db.View(ctx, func(tx *bolttable.ReadTx) error {
		now := d.now()
		s, err := d.stand(tx, c, now)
		if err != nil {
			return err
		}
		if err := d.may(s, need, now); err != nil {
			return err
		}
		return fn(tx, s)
	})
}

// used notes that a key was used, or that a session has left the named
// networks: from then on the shorter time holds, also for what is open. A
// failure costs nobody a call.
func (d *Door) used(ctx context.Context, r *http.Request, s *standing, now time.Time) {
	if s.key != 0 && now.Sub(s.seen) < seenEvery {
		return
	}
	from, _ := whence(r)
	d.noted(ctx, func(tx *bolttable.Tx) error {
		if s.key != 0 {
			return keyUsed(tx, s.key, s.secret, from, now)
		}
		e, found, err := sessions.Get(tx.Read(), s.session)
		if err != nil || !found {
			return err
		}
		e.From = from
		return sessions.Put(tx, s.session, &e)
	})
}

func (d *Door) noted(ctx context.Context, save func(*bolttable.Tx) error) {
	err := d.db.Update(ctx, save)
	if err != nil && ctx.Err() == nil {
		d.log.WarnContext(ctx, "the last use of a session or key was not saved", "error", err)
	}
}

func keyUsed(tx *bolttable.Tx, id int64, hash, from string, now time.Time) error {
	k, _, err := keys.Get(tx.Read(), id)
	if err != nil {
		return err
	}
	sent := k.secret(hash, now)
	if sent == nil || !sent.Used.Before(now) {
		return nil
	}
	sent.Used, sent.From = now, from
	return keys.Put(tx, id, &k)
}

// sessionAlive notes that somebody did something in a session that has not
// ended meanwhile.
func (d *Door) sessionAlive(tx *bolttable.Tx, s *standing, from string) error {
	now := d.now()
	e, found, err := sessions.Get(tx.Read(), s.session)
	if err != nil || !found || now.Sub(e.Seen) < seenEvery || d.rules.Load().over(&e, s.at, now) {
		return err
	}
	e.Seen, e.From = now, from
	return sessions.Put(tx, s.session, &e)
}

func (d *Door) tidyEveryMinute() {
	defer close(d.tidied)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
			if err := d.tidy(d.ctx); err != nil && d.ctx.Err() == nil {
				d.log.Error("ended sessions and codes were not removed", "error", err)
			}
			if err := d.sayAgain(d.ctx); err != nil && d.ctx.Err() == nil {
				d.log.Warn("the app could not take the news of a sign-out; it is told again every minute", "error", err)
			}
		}
	}
}

// tidy removes what has ended by itself, sessions, keys and codes, and ends
// its connections. No refusal waits for it: stand looks at the time too.
func (d *Door) tidy(ctx context.Context) error {
	some := false
	now := d.now()
	err := d.db.View(ctx, func(tx *bolttable.ReadTx) error {
		o, err := ended(tx, d.rules.Load(), now)
		some = len(o.sessions)+len(o.keys)+len(o.secrets)+len(o.codes)+len(o.spent) > 0
		return err
	})
	if err != nil || !some {
		return err
	}
	return d.change(ctx, func(c *change) error {
		o, err := ended(c.tx.Read(), c.rules, c.now)
		if err != nil {
			return err
		}
		for id, k := range o.keys { // the keys it made end no later
			if err := c.keyEnded(id, k); err != nil {
				return err
			}
		}
		for id, k := range o.secrets {
			k.Secrets = slices.DeleteFunc(k.Secrets, func(s secret) bool { return s.over(c.now) })
			if err := keys.Put(c.tx, id, k); err != nil {
				return err
			}
			c.ends(id, true)
		}
		c.aged = append(c.aged, o.sessions...)
		return errors.Join(removeAll(c.tx, sessions, o.sessions), removeAll(c.tx, codes, o.codes), removeAll(c.tx, spent, o.spent))
	})
}

func (c *change) keyEnded(id int64, k *key) error {
	if _, err := keys.Delete(c.tx, id); err != nil {
		return err
	}
	c.ends(id, true)
	return c.note("key.ended", entry{Person: k.Person, Key: id, Name: k.Name, Lost: k.Grant.all()})
}

// overdue is what has ended by itself.
type overdue struct {
	sessions     []int64
	keys         map[int64]*key
	secrets      map[int64]*key // keys with an ended secret, not ended themselves
	codes, spent [][]byte
}

func ended(tx *bolttable.ReadTx, r *rules, now time.Time) (overdue, error) {
	o := overdue{keys: map[int64]*key{}, secrets: map[int64]*key{}}
	err := errors.Join(
		sessions.Scan(tx, bolttable.Range{}, func(id int64, e *session) (bool, error) {
			if r.over(e, e.from(), now) {
				o.sessions = append(o.sessions, id)
			}
			return true, nil
		}),
		keys.Scan(tx, bolttable.Range{}, func(id int64, e *key) (bool, error) {
			if e.over(now) {
				o.keys[id] = e
			} else if slices.ContainsFunc(e.Secrets, func(s secret) bool { return s.over(now) }) {
				o.secrets[id] = e
			}
			return true, nil
		}),
		codes.Scan(tx, bolttable.Range{}, func(digest []byte, e *code) (bool, error) {
			if !now.Before(e.Ends) {
				o.codes = append(o.codes, digest)
			}
			return true, nil
		}),
		spent.Scan(tx, bolttable.Range{}, func(mark []byte, e *ends) (bool, error) {
			if !now.Before(e.At) {
				o.spent = append(o.spent, mark)
			}
			return true, nil
		}),
	)
	return o, err
}

func noPeople(tx *bolttable.ReadTx) (bool, error) {
	empty := true
	err := people.Scan(tx, bolttable.Range{}, func(int64, *person) (bool, error) { empty = false; return false, nil })
	return empty, err
}

// newID is a random number a person, key or session keeps for ever. Every
// JSON reader keeps it exactly.
func newID() int64 {
	var b [8]byte
	_, _ = rand.Read(b[:])                                  // never fails (Go 1.24+)
	return int64(binary.BigEndian.Uint64(b[:])>>11) | 1<<40 //nolint:gosec // 53 bits; never zero, never short
}
