package signin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/mailsend"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/sqlitestore/settings"
	"github.com/cplieger/go/storewire/settingsapi"
)

// name is the first word of the calls and of their address.
const name = "signin"

// Config configures a [Set].
type Config struct {
	// App is the app's name, "notes", which a file of its settings has, and Title
	// the name a person sees in the window for a passkey, "Notes". No password
	// may be made of either.
	App, Title string
	// ReadRight is the app's right for reading its settings. An owner alone saves.
	ReadRight string
	// Rules is what the app decides by itself, such as KeyPrefix. What follows
	// from the settings has to be left empty: HTTPSOrigin, Origins, Passkeys,
	// RequireSecondFactor, OwnerPasswordsOnly, Breach and Mail.
	Rules account.Rules
	// Pages are the pages of the app that the links in its mails open. With them the
	// settings have the section "mail", and the app sends the mails of the sign-in
	// once an owner has named a server. Without them there is no section.
	Pages mailsend.Pages
	// Callback is the path of the way back from a login service under the app's
	// address, "/api/auth/oidc/callback", as accesshttp has it. With it the settings
	// have the section "provider", and an owner sets a login service up on the page.
	// Without it there is no section.
	Callback string
	// OnePerson says that the app has one account, as its account.Policy does. The
	// section "provider" has nothing about other people then.
	OnePerson bool
	// Sealer seals the secrets of the sections.
	Sealer *sealed.Sealer
	// Sections and Rows are what else belongs onto the page and to this
	// installation, such as the trusted proxies: a row for each section.
	Sections []settings.Definition
	Rows     []settingsapi.Row
	// Named is told the names when they are read first and after each change of
	// them, one call at a time, for the app's certificate and its list of hosts.
	// It may run inside a save: so it writes nothing into the file of these
	// settings, waits for nothing that does, and returns at once. Whatever takes
	// time, such as a certificate, is ordered in the background.
	Named func(Address)
	// Landed makes the app go by what Sections and Rows hold. It runs after each
	// save, each file and [Set.SetAddress], once the address and the times are in force and before
	// the answer goes out, as storewire's settingsapi.Set.Landed says. Nil where
	// they may take effect a moment later, by the store's OnSaved.
	Landed func(context.Context) error
	// Logger is slog.Default() while nil.
	Logger *slog.Logger
}

// Set is the settings of a sign-in, in the file of the accounts. Build one with
// [New], put its [Set.Part] into the file, and [Set.Open] it before account.New.
type Set struct {
	address *settings.Section[Address]
	stay    *settings.Section[Stay]
	factors *settings.Section[Factors]
	mail    *mailer       // nil without Config.Pages
	login   *loginService // nil without Config.Callback
	breach  atomic.Bool   // the app has asked for the client of Breach
	all     *settings.Settings
	now     atomic.Pointer[state]
	db      atomic.Pointer[sqlitestore.DB]
	turn    chan struct{} // one load at a time, so that no older one lands last
	cfg     Config
}

// state is what the settings say at one moment. A state is never changed.
type state struct {
	err     error // the settings could not be read; the rest is from before
	address Address
	rules   account.Rules
	stay    Stay
	mail    mailsend.Server
	mailOn  bool
	// provider is the login service, and wanted what stands for it, nil while it is off.
	provider Provider
	wanted   *wantedProvider
	tags     [5]string
}

var (
	errNotOpen = errors.New("signin: the settings are not open")
	errStore   = errors.New("signin: the accounts lie in another store than the settings")
)

// check refuses an app that lacks something, or that decides by itself what follows
// from the settings.
func (cfg *Config) check() error {
	r := cfg.Rules
	switch {
	case cfg.App == "" || cfg.Title == "" || cfg.ReadRight == "":
		return errors.New("signin: Config needs App, Title and ReadRight")
	case r.HTTPSOrigin != "" || len(r.Origins) != 0 || !reflect.ValueOf(r.Passkeys).IsZero() || r.RequireSecondFactor || r.OwnerPasswordsOnly || r.Breach != account.BreachOff || r.Mail:
		return errors.New("signin: Config.Rules has HTTPSOrigin, Origins, Passkeys, RequireSecondFactor, OwnerPasswordsOnly, Breach or Mail, which follow from the settings")
	case cfg.Callback != "":
		return cfg.checkCallback()
	}
	return nil
}

func (cfg *Config) checkCallback() error {
	r := cfg.Rules
	switch {
	case !strings.HasPrefix(cfg.Callback, "/"):
		return errors.New("signin: Config.Callback is no path that begins with /")
	case !reflect.ValueOf(r.OIDC).IsZero() || r.OIDCAdmission.Claim != "" || r.Provisioning.Enabled || r.Provisioning.SyncRights:
		return errors.New("signin: Config.Rules has OIDC, OIDCAdmission or Provisioning, which follow from the settings where there is a Config.Callback")
	}
	return nil
}

// New builds a Set.
func New(cfg Config) (*Set, error) { //nolint:gocritic // a configuration is given by value
	if err := cfg.check(); err != nil {
		return nil, err
	}
	s := &Set{
		cfg:     cfg,
		turn:    make(chan struct{}, 1),
		address: &settings.Section[Address]{Name: "address", Local: true, Default: defaultAddress, Check: checkAddress},
		stay:    &settings.Section[Stay]{Name: "stay", Local: true, Default: defaultStay},
		factors: &settings.Section[Factors]{Name: "factors", Local: true, Default: defaultFactors},
	}
	all := []settings.Definition{s.address, s.stay, s.factors}
	if cfg.Pages != (mailsend.Pages{}) {
		s.mail = &mailer{section: &settings.Section[Mail]{Name: "mail", Local: true, Default: defaultMail, Check: checkMail, Secrets: []settings.Secret{{Name: secretPassword, For: []string{"host", "port", "encryption", "username"}}}}}
		all = append(all, s.mail.section)
	}
	if cfg.Callback != "" {
		s.login = newLoginService(&cfg)
		all = append(all, s.login.definition())
	}
	var err error
	if s.all, err = settings.New(cfg.App, cfg.Sealer, httpwire.FieldsRefused, append(all, cfg.Sections...)...); err != nil {
		return nil, fmt.Errorf("signin: %w", err)
	}
	if s.mail != nil {
		s.mail.sender, err = mailsend.New(mailsend.Config{Server: s.mailServer, Pages: cfg.Pages, App: cfg.Title, Logger: cfg.Logger})
		if err != nil {
			return nil, fmt.Errorf("signin: %w", err)
		}
	}
	return s, nil
}

// Part is the tables of the settings. They belong into the file of the
// accounts, beside accessdb.Part: one save writes both.
func (s *Set) Part() sqlitestore.Part { return s.all.Part() }

// Settings is the set itself, for a command that shows what a file holds after a restore
// (backup.Config.Settings). It is for reading: a save through it asks nobody, and can lock
// every owner out.
func (s *Set) Settings() *settings.Settings { return s.all }

// Open reads the settings from db and follows them until stop, which a file that
// is closed and opened again needs in between.
func (s *Set) Open(ctx context.Context, db *sqlitestore.DB) (stop func(), err error) {
	run, cancel := context.WithCancel(context.WithoutCancel(ctx))
	var runs sync.WaitGroup
	// Before the first read, so that no save falls between the two.
	unhook := db.OnSaved(func(all []sqlitestore.Change) {
		if slices.ContainsFunc(all, func(c sqlitestore.Change) bool {
			return slices.Contains([]string{"settings." + s.address.Name, "settings." + s.stay.Name, "settings." + s.factors.Name, "settings.mail", "settings." + sectionProvider}, c.Kind)
		}) {
			s.follow(run, db)
		}
	})
	stop = func() {
		cancel()
		unhook() // returns once the last follow has
		runs.Wait()
		s.db.CompareAndSwap(db, nil)
	}
	s.db.Store(db)
	if err := s.load(ctx, db); err != nil {
		stop()
		return nil, err
	}
	if s.login != nil {
		runs.Go(func() { s.login.run(run, s) })
	}
	return stop, nil
}

// landed takes a save over before it is answered, so that the app goes by it
// when the page hears that it is saved.
func (s *Set) landed(ctx context.Context) error {
	db, err := s.file()
	if err != nil {
		return err
	}
	if err := s.load(ctx, db); err != nil || s.cfg.Landed == nil {
		return err
	}
	return s.cfg.Landed(ctx)
}

// follow loads until it could. It alone says that the settings cannot be read,
// since it alone reads again: one failed read of a call that waits for its
// answer would keep everybody out until the next change.
func (s *Set) follow(ctx context.Context, db *sqlitestore.DB) {
	for {
		was := s.now.Load()
		err := s.load(ctx, db)
		if err == nil {
			return
		}
		if ctx.Err() == nil {
			kept := state{}
			if was != nil {
				kept = *was
			}
			kept.err = err
			s.now.CompareAndSwap(was, &kept) // unless another load could, meanwhile
			s.log().Error("access.settings.unreadable", "error_type", fmt.Sprintf("%T", err), "detail", "nobody can sign in until the settings of the sign-in can be read")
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

// load makes the app go by what db holds, or changes nothing.
func (s *Set) load(ctx context.Context, db *sqlitestore.DB) error {
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if s.db.Load() != db {
		return errNotOpen // closed while this waited, and another may be open by now
	}
	was := s.now.Load()
	var next *state
	err := db.Read(ctx, func(ctx context.Context, tx *sqlitestore.Tx) (err error) {
		next, err = s.read(ctx, tx)
		return err
	})
	if err != nil {
		return err
	}
	s.goBy(was, next)
	return nil
}

// goBy makes the app go by next in place of was: first the names, so that it
// answers to an address before anything goes by it. The caller has the turn.
func (s *Set) goBy(was, next *state) {
	if s.cfg.Named != nil && (was == nil || !was.address.equal(next.address)) {
		s.cfg.Named(next.address.clone())
	}
	s.now.Store(next)
	if s.login != nil {
		s.login.goBy(next.wanted)
	}
}

// catchUp makes the app go by what tx found, before the save changes it. A save is
// judged against the rules in force, and the one before it may have landed a
// moment ago without the app going by it yet.
func (s *Set) catchUp(ctx context.Context, tx *sqlitestore.Tx) error {
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	was := s.now.Load()
	next, err := s.read(ctx, tx)
	if err != nil {
		return err
	}
	s.goBy(was, next)
	return nil
}

// read is the state that q has: the one of now while nothing has changed.
func (s *Set) read(ctx context.Context, q sqlitestore.Queryer) (*state, error) {
	address, err := s.addressIn(ctx, q)
	if err != nil {
		return nil, err
	}
	stay, err := s.stay.Stored(ctx, q)
	if err != nil {
		return nil, err
	}
	factors, err := s.factorsIn(ctx, q)
	if err != nil {
		return nil, err
	}
	next := &state{address: address.Value, stay: stay.Value, tags: [5]string{address.Tag, stay.Tag, factors.Tag}}
	if mailErr := s.readMail(ctx, q, next); mailErr != nil {
		return nil, mailErr
	}
	if providerErr := s.readProvider(ctx, q, next); providerErr != nil {
		return nil, providerErr
	}
	if now := s.now.Load(); now != nil && now.err == nil && now.tags == next.tags {
		return now, nil
	}
	next.rules, err = s.rulesOf(address.Value, factors.Value, &next.provider)
	if err != nil {
		return nil, err
	}
	return next, nil
}

// addressIn is the stored address with the names that are none left out: account
// refuses all rules that have one of them, and then nobody could sign in.
func (s *Set) addressIn(ctx context.Context, q sqlitestore.Queryer) (settings.Stored[Address], error) {
	st, err := s.address.Stored(ctx, q)
	st.Value = st.Value.usable()
	return st, err
}

// factorsIn is what is stored of the factors. What this version cannot read
// counts as on, the stricter side of each, and the page names the field.
func (s *Set) factorsIn(ctx context.Context, q sqlitestore.Queryer) (settings.Stored[Factors], error) {
	st, err := s.factors.Stored(ctx, q)
	lost := func(field string) bool {
		return slices.ContainsFunc(st.Invalid, func(f errcode.Field) bool { return f.Path == field || f.Path == "body" })
	}
	st.Value.SecondFactor = st.Value.SecondFactor || lost("second_factor")
	st.Value.OwnerPasswordsOnly = st.Value.OwnerPasswordsOnly || lost("owner_passwords_only")
	st.Value.RefuseBreached = st.Value.RefuseBreached || lost("refuse_breached")
	return st, err
}

// rulesOf is the app's rules with what follows from v, w and p.
func (s *Set) rulesOf(v Address, w Factors, p *Provider) (account.Rules, error) {
	r := s.cfg.Rules
	r.RequireSecondFactor, r.OwnerPasswordsOnly = w.SecondFactor, w.OwnerPasswordsOnly
	r.Breach = account.BreachOff
	if w.RefuseBreached {
		r.Breach = account.BreachFailOpen // the service outside must keep nobody from a password
	}
	r.HTTPSOrigin = string(v.Address)
	r.ForbiddenWords = slices.Concat(r.ForbiddenWords, []string{s.cfg.App, s.cfg.Title})
	for _, a := range v.Aliases {
		r.Origins = append(r.Origins, string(a))
	}
	p.rulesFor(&r)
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

// Address is the address and the further names that q has, inside a save of
// another section too, for what goes by both.
func (s *Set) Address(ctx context.Context, q sqlitestore.Queryer) (Address, error) {
	v, err := s.addressIn(ctx, q)
	return v.Value, err
}

// Breach is account.Config.Breach: the client that asks whether a password stands in a
// known data breach, once an owner has switched that on.
func (s *Set) Breach() *http.Client {
	s.breach.Store(true)
	return &http.Client{Timeout: 5 * time.Second}
}

// Rules is account.Config.Rules.
func (s *Set) Rules(ctx context.Context, tx account.Tx) (account.Rules, error) {
	if tx == nil {
		now := s.now.Load()
		if now == nil {
			return account.Rules{}, errNotOpen
		}
		return s.rulesNow(now), now.err
	}
	t, ok := accessdb.SQL(tx)
	if !ok {
		return account.Rules{}, errStore
	}
	now, err := s.read(ctx, t)
	if err != nil {
		return account.Rules{}, err
	}
	return s.rulesNow(now), nil
}

// rulesNow are now's rules, with whether mail goes out at this moment, since a server
// that refuses the app's sign-in again and again gets none, and with the login service
// once it has been reached.
func (s *Set) rulesNow(now *state) account.Rules {
	r := now.rules
	if now.wanted != nil {
		if p := s.login.standing(now.wanted); p != nil {
			r.OIDC = oidc.Method(p)
		}
	}
	r.Mail = now.mailOn && !s.mail.sender.Off()
	return r
}

// Timeouts is access.Config.TimeoutSource. While the settings cannot be read it
// answers what they said last.
func (s *Set) Timeouts() access.SessionTimeouts {
	if now := s.now.Load(); now != nil {
		return now.stay.timeouts()
	}
	return access.SessionTimeouts{}
}

// Conditions are what an admin has to know about the settings, the mail server and the login
// service, to be read each time the app builds its status, beside [accesswire.Conditions]: the
// sections, the app's own included, with a stored value that this version does not take, whose
// code is in settings.ConditionCodes, a mail server that takes no mail, and a login service
// that cannot be reached.
func (s *Set) Conditions(ctx context.Context) (all []health.Condition, err error) {
	db, err := s.file()
	if err != nil {
		return nil, err
	}
	err = db.Read(ctx, func(ctx context.Context, tx *sqlitestore.Tx) (err error) {
		all, err = s.all.Conditions(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	if s.mail != nil {
		if f, failing := s.mail.sender.Failing(); failing {
			all = append(all, accesswire.MailCondition(f))
		}
	}
	if s.login != nil {
		if f := s.login.failing.Load(); f != nil && time.Since(f.since) >= unreachedShown {
			all = append(all, accesswire.ProviderCondition(f.since, string(f.reason)))
		}
	}
	return all, nil
}

// Secrets are the secrets of the settings as the app uses them now, for what keeps them
// out of its log.
func (s *Set) Secrets() (all []masked.Secret) {
	now := s.now.Load()
	if now == nil {
		return nil
	}
	if !now.mail.Password.IsZero() {
		all = append(all, now.mail.Password)
	}
	if now.wanted != nil && !now.wanted.config.ClientSecret.IsZero() {
		all = append(all, now.wanted.config.ClientSecret)
	}
	return all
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
