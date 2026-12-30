package signin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/sqlitestore/settings"
	"github.com/cplieger/go/storewire/settingsapi"
)

// name is the first word of the calls and of their address.
const name = "signin"

// Config configures a [Set].
type Config struct {
	// App is the app's name, "notes", which a file of its settings has.
	App string
	// Title is the name a person sees in the window for a passkey, "Notes".
	Title string
	// ReadRight is the app's right for reading its settings. An owner alone saves.
	ReadRight string
	// Rules is what the app decides by itself, such as KeyPrefix. What follows
	// from the settings has to be left empty: HTTPSOrigin, Origins and Passkeys.
	Rules account.Rules
	// Sealer seals the secrets of the sections.
	Sealer *sealed.Sealer
	// Sections and Rows are what else belongs onto the page and to this
	// installation, such as the trusted proxies: a row for each section.
	Sections []settings.Definition
	Rows     []settingsapi.Row
	// Named is told the names when they are read first and after each change of
	// them, one call at a time, for the app's certificate and its list of hosts.
	// It saves no settings.
	Named func(Address)
	// Logger is slog.Default() while nil.
	Logger *slog.Logger
}

// Set is the settings of a sign-in, in the file of the accounts. Build one with
// [New], put its [Set.Part] into the file, and [Set.Open] it before account.New.
type Set struct {
	address *settings.Section[Address]
	stay    *settings.Section[Stay]
	all     *settings.Settings
	now     atomic.Pointer[state]
	db      atomic.Pointer[sqlitestore.DB]
	cfg     Config
	mu      sync.Mutex // one load at a time, so that no older one lands last
}

// state is what the settings say at one moment. A state is never changed.
type state struct {
	err     error // the settings could not be read; the rest is from before
	address Address
	rules   account.Rules
	stay    Stay
	tags    [2]string
}

var (
	errNotOpen = errors.New("signin: the settings are not open")
	errStore   = errors.New("signin: the accounts lie in another store than the settings")
)

// New builds a Set.
func New(cfg Config) (*Set, error) {
	if cfg.App == "" || cfg.Title == "" || cfg.ReadRight == "" {
		return nil, errors.New("signin: Config needs App, Title and ReadRight")
	}
	if r := cfg.Rules; r.HTTPSOrigin != "" || len(r.Origins) != 0 || !reflect.ValueOf(r.Passkeys).IsZero() {
		return nil, errors.New("signin: Config.Rules has HTTPSOrigin, Origins or Passkeys, which follow from the address")
	}
	s := &Set{
		cfg:     cfg,
		address: &settings.Section[Address]{Name: "address", Local: true, Default: defaultAddress, Check: checkAddress},
		stay:    &settings.Section[Stay]{Name: "stay", Local: true, Default: defaultStay},
	}
	var err error
	if s.all, err = settings.New(cfg.App, cfg.Sealer, append([]settings.Definition{s.address, s.stay}, cfg.Sections...)...); err != nil {
		return nil, fmt.Errorf("signin: %w", err)
	}
	return s, nil
}

// Part is the tables of the settings. They belong into the file of the
// accounts, beside accessdb.Part: one save writes both.
func (s *Set) Part() sqlitestore.Part { return s.all.Part() }

// Open reads the settings from db and follows them until stop, which a file that
// is closed and opened again needs in between.
func (s *Set) Open(ctx context.Context, db *sqlitestore.DB) (stop func(), err error) {
	run, cancel := context.WithCancel(context.WithoutCancel(ctx))
	// Before the first read, so that no save falls between the two.
	unhook := db.OnSaved(func(all []sqlitestore.Change) {
		if slices.ContainsFunc(all, func(c sqlitestore.Change) bool {
			return c.Kind == "settings."+s.address.Name || c.Kind == "settings."+s.stay.Name
		}) {
			s.follow(run, db)
		}
	})
	stop = func() {
		cancel()
		unhook() // returns once the last load has
		s.db.CompareAndSwap(db, nil)
	}
	if err := s.load(ctx, db); err != nil {
		stop()
		return nil, err
	}
	s.db.Store(db)
	return stop, nil
}

// landed takes a save over before it is answered, so that the app goes by it
// when the page hears that it is saved.
func (s *Set) landed(ctx context.Context) error {
	db, err := s.file()
	if err != nil {
		return err
	}
	return s.load(ctx, db)
}

// follow loads until it could.
func (s *Set) follow(ctx context.Context, db *sqlitestore.DB) {
	for {
		err := s.load(ctx, db)
		if err == nil {
			return
		}
		if ctx.Err() == nil {
			s.log().Error("signin: the settings cannot be read; nobody can sign in until they are", "err_class", fmt.Sprintf("%T", err))
		}
		select {
		case <-ctx.Done():
			return
		case <-db.Stopped():
			return
		case <-time.After(time.Second):
		}
	}
}

func (s *Set) load(ctx context.Context, db *sqlitestore.DB) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.now.Load()
	var next *state
	err := db.Read(ctx, func(ctx context.Context, tx *sqlitestore.Tx) (err error) {
		next, err = s.read(ctx, tx)
		return err
	})
	if err != nil && ctx.Err() != nil {
		return err // stopped: it says nothing of the settings
	}
	if err != nil {
		kept := state{}
		if was != nil {
			kept = *was
		}
		kept.err = err
		s.now.Store(&kept)
		return err
	}
	// First the names, so that the app answers to an address before anything goes
	// by it.
	if s.cfg.Named != nil && (was == nil || !was.address.equal(next.address)) {
		s.cfg.Named(next.address.clone())
	}
	s.now.Store(next)
	return nil
}

// read is the state that q has: the one of now while nothing has changed.
func (s *Set) read(ctx context.Context, q sqlitestore.Queryer) (*state, error) {
	address, err := s.address.Get(ctx, q)
	if err != nil {
		return nil, err
	}
	stay, err := s.stay.Get(ctx, q)
	if err != nil {
		return nil, err
	}
	tags := [2]string{address.Tag, stay.Tag}
	if now := s.now.Load(); now != nil && now.err == nil && now.tags == tags {
		return now, nil
	}
	rules, err := s.rulesOf(address.Value)
	if err != nil {
		return nil, err
	}
	return &state{address: address.Value, stay: stay.Value, rules: rules, tags: tags}, nil
}

// rulesOf is the app's rules with what follows from v.
func (s *Set) rulesOf(v Address) (account.Rules, error) {
	r := s.cfg.Rules
	r.HTTPSOrigin = string(v.Address)
	for _, a := range v.Aliases {
		r.Origins = append(r.Origins, string(a))
	}
	r.Passkeys = webauthn.Method(nil) // none without a name
	if o, ok := v.Address.parse(); ok {
		rp, err := webauthn.New(webauthn.RPConfig{ID: o.Host(), DisplayName: s.cfg.Title, Origins: []string{o.String()}})
		if err != nil {
			return account.Rules{}, fmt.Errorf("signin: the address: %w", err)
		}
		r.Passkeys = webauthn.Method(rp)
	}
	return r, nil
}

// Rules is account.Config.Rules.
func (s *Set) Rules(ctx context.Context, tx account.Tx) (account.Rules, error) {
	if tx == nil {
		now := s.now.Load()
		if now == nil {
			return account.Rules{}, errNotOpen
		}
		return now.rules, now.err
	}
	t, ok := accessdb.SQL(tx)
	if !ok {
		return account.Rules{}, errStore
	}
	now, err := s.read(ctx, t)
	if err != nil {
		return account.Rules{}, err
	}
	return now.rules, nil
}

// Timeouts is access.Config.TimeoutSource. While the settings cannot be read it
// answers what they said last.
func (s *Set) Timeouts() access.SessionTimeouts {
	if now := s.now.Load(); now != nil {
		return now.stay.timeouts()
	}
	return access.SessionTimeouts{}
}

func (s *Set) file() (*sqlitestore.DB, error) {
	if db := s.db.Load(); db != nil {
		return db, nil
	}
	return nil, errNotOpen
}

func (s *Set) log() *slog.Logger {
	if s.cfg.Logger != nil {
		return s.cfg.Logger
	}
	return slog.Default()
}

func (v Address) equal(o Address) bool {
	return v.Address == o.Address && slices.Equal(v.Aliases, o.Aliases)
}

func (v Address) clone() Address {
	v.Aliases = slices.Clone(v.Aliases)
	return v
}

func entry(list string, i int) string { return list + "[" + strconv.Itoa(i) + "]" }
