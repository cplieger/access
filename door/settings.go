package door

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/bolttable/v2/settings"
	"github.com/cplieger/go/api"
)

// SignInRules are the settings of the sign-in. They lie in the accounts
// file, so bringing back the app's data never loosens them.
type SignInRules struct {
	// Everybody needs a second factor. When it is off, whoever has one is
	// still asked for it.
	SecondFactor bool `json:"second_factor"`
	// Where people stay signed in for longer: address ranges such as
	// 192.168.1.0/24. Signing in itself is the same everywhere.
	Networks []string `json:"networks" max:"32"`
	// How long somebody stays signed in there without doing anything, in
	// minutes.
	IdleThere int `json:"idle_there" min:"10" max:"10080" form:"minutes"`
	// The same anywhere else, in minutes.
	IdleElsewhere int `json:"idle_elsewhere" min:"5" max:"1440" form:"minutes"`
	// After so many days people sign in again in any case.
	LongestDays int          `json:"longest_days" min:"1" max:"90" form:"days"`
	Service     LoginService `json:"service"`
}

// LoginService is a login service of one's own, such as Authentik. Only an
// admin may change it: whoever runs it can become anybody it knows.
type LoginService struct {
	On       bool            `json:"on"`
	Name     string          `json:"name" max:"64"` // Shown on the button.
	Issuer   string          `json:"issuer" max:"512" form:"address"`
	ClientID string          `json:"client_id" max:"256"`
	Secret   settings.Secret `json:"secret,omitzero" for:"issuer"`
	// People who are no admin sign in with it and in no other way.
	Only bool `json:"only"`
	// Whoever it knows gets an account at their first sign-in.
	NewPeople bool `json:"new_people"`
	// Then only whoever it names as a member of this group; when it is
	// empty, everybody.
	Group string `json:"group" max:"256"`
	// What a new person may do from the start: ordinary permissions, no
	// grave ones. It counts once, when the account is made.
	NewPeopleHold []string `json:"new_people_hold" max:"200"`
}

// same reports whether two hold the same settings, whatever their secrets.
func (s *LoginService) same(as *LoginService) bool {
	a, b := *s, *as
	a.Secret, a.NewPeopleHold, b.Secret, b.NewPeopleHold = settings.Secret{}, nil, settings.Secret{}, nil
	return reflect.DeepEqual(a, b) && slices.Equal(s.NewPeopleHold, as.NewPeopleHold)
}

var (
	allSettings = bolttable.Must(settings.New(kept, "access.settings"))
	signInRules = bolttable.Must(settings.Define(allSettings, "sign_in", settings.Options[SignInRules]{
		About: "How people sign in.", Read: rights.SignInSettings, Edit: rights.SignInSettings,
		Default: SignInRules{SecondFactor: true, Networks: []string{}, IdleThere: 12 * 60, IdleElsewhere: 30, LongestDays: 7, Service: LoginService{NewPeopleHold: []string{}}},
		Check: func(_ context.Context, _, next *SignInRules) (bad []settings.Fault) {
			for i, n := range next.Networks {
				if p, err := netip.ParsePrefix(n); err != nil || p.Bits() == 0 || p != p.Masked() {
					bad = append(bad, settings.Fault{Path: "networks[" + strconv.Itoa(i) + "]", Code: "no_network"})
				}
			}
			if next.IdleThere < next.IdleElsewhere {
				bad = append(bad, settings.Fault{Path: "idle_there", Code: "shorter_than_elsewhere"})
			}
			return bad
		},
		Within: func(ctx context.Context, tx *bolttable.Tx, old, next *SignInRules) error {
			decide, ok := ctx.Value(withinKey{}).(func(tx *bolttable.Tx, old, next *SignInRules) error)
			if !ok {
				return errors.New("door: the settings are saved by a call only")
			}
			return decide(tx, old, next)
		},
	}))
)

// withinKey carries what rulesSave decides inside the save.
type withinKey struct{}

// rules are the settings as they are used.
type rules struct {
	SignInRules
	networks []netip.Prefix
	// service is nil when there is none, and when the one in the settings
	// cannot be used. The rule that it is the only way holds all the same.
	service *service
	blind   atomic.Bool // the log says already that addresses cannot be told
}

func (r *rules) onlyService() bool { return r.Service.On && r.Service.Only }

// useRules takes stored settings into use. A login service that cannot be
// used, say because its secret was sealed with another key, only gets a
// warning: admins sign in without it and repair it.
func (d *Door) useRules(ctx context.Context, v SignInRules) error {
	r := &rules{SignInRules: v}
	for _, n := range v.Networks {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			return err
		}
		r.networks = append(r.networks, p)
	}
	if v.Service.On {
		err := d.openService(&v)
		if old := d.rules.Load(); err == nil && old != nil && old.service != nil && old.service.Secret.Text() == v.Service.Secret.Text() && old.service.same(&v.Service) {
			r.service = old.service // whoever is on the way arrives
		} else if err == nil {
			r.service, err = d.newService(v.Service)
		}
		if err != nil {
			r.service = nil
			d.log.WarnContext(ctx, "the login service in the settings cannot be used; an admin can sign in without it", "error", err)
		}
	}
	d.rules.Store(r)
	return nil
}

func (d *Door) readRules(ctx context.Context) error {
	c, err := signInRules.Read(ctx, d.db)
	if err != nil {
		return err
	}
	return d.useRules(ctx, c.Value)
}

// near reports whether an address is on a network an admin named. One that
// cannot be told, the zero Addr, is on none.
func (r *rules) near(at netip.Addr) bool {
	return at.IsValid() && slices.ContainsFunc(r.networks, func(p netip.Prefix) bool { return p.Contains(at.Unmap()) })
}

// sayBlind writes into the log, once for each state of the settings, why
// people on a named network are signed out after the shorter time.
func (r *rules) sayBlind(log *slog.Logger, at netip.Addr) {
	if !at.IsValid() && len(r.networks) > 0 && r.blind.CompareAndSwap(false, true) {
		log.Warn("networks are named where people stay signed in for longer, but this app cannot tell where a request comes from, so the shorter time holds; name the proxy in front of it, or let the container network pass addresses on")
	}
}

// ends is when a session is over for somebody at an address, if nobody does
// anything more. The longer time counts only when they are on a named network
// and were on one when they last did something.
func (r *rules) ends(e *session, at netip.Addr) time.Time {
	idle := r.IdleElsewhere
	if r.near(at) && r.near(e.from()) {
		idle = r.IdleThere
	}
	last, longest := e.Seen.Add(time.Duration(idle)*time.Minute), e.SignedIn.Add(r.longest())
	if longest.Before(last) {
		return longest
	}
	return last
}

func (r *rules) over(e *session, at netip.Addr, now time.Time) bool {
	return !now.Before(r.ends(e, at))
}

func (r *rules) longest() time.Duration { return time.Duration(r.LongestDays) * 24 * time.Hour }

// SignInRulesRead is the settings with what a person needs to change them.
type SignInRulesRead struct {
	SignInRules
	Version string `json:"tag"` // Send it as If-Match with a save.
	// The network this request comes from, to add it; left out when it
	// cannot be told. Then the shorter time holds for everybody who comes
	// this way: say so beside the networks. Mostly a proxy is not named in
	// the app's settings, or a container network hides who calls.
	Here string `json:"here,omitempty"`
	// Named networks that are not private: everybody there counts, and a
	// provider may give the range to somebody else.
	Public []string `json:"public_networks"`
}

// Tag changes with the content.
func (r SignInRulesRead) Tag() string { return r.Version }

type (
	rulesSave struct {
		Read api.IfMatch
		Body SignInRules
	}
	rulesTry struct{ Body SignInRules }
)

func (d *Door) shownRules(ctx context.Context, c settings.Current[SignInRules]) SignInRulesRead {
	out := SignInRulesRead{SignInRules: c.Shown(), Version: c.Tag, Public: []string{}}
	if at, ok := api.ClientAddr(api.Request(ctx)); ok {
		bits := 24
		if at.Is6() {
			bits = 64
		}
		out.Here = netip.PrefixFrom(at, bits).Masked().String()
	}
	for _, n := range out.Networks {
		if p, err := netip.ParsePrefix(n); err == nil && !private(p) {
			out.Public = append(out.Public, n)
		}
	}
	return out
}

func private(p netip.Prefix) bool {
	shared := netip.MustParsePrefix("100.64.0.0/10") // networks such as Tailscale and NetBird
	a := p.Addr()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || shared.Overlaps(p) && p.Bits() >= shared.Bits()
}

func (d *Door) rulesRead(ctx context.Context, _ none) (SignInRulesRead, error) {
	if err := d.read(ctx, rights.SignInSettings, func(*bolttable.ReadTx, *standing) error { return nil }); err != nil {
		return SignInRulesRead{}, err
	}
	c, err := signInRules.Read(ctx, d.db)
	return d.shownRules(ctx, c), err
}

// mayRules refuses a change of the login service to whoever is no admin, and
// first permissions of new people that nobody may be given this way.
func (d *Door) mayRules(s *standing, old, next *SignInRules) error {
	a, b := old.Service, next.Service
	had := a.Secret.Text()
	same := b.Secret.Text() == had && !b.Secret.Clear // inside the save, and when there is none
	if b.Secret.Value == nil && b.Secret.Set && !b.Secret.Clear {
		same = true // sent back as it was read
	}
	if same && a.same(&b) {
		return nil
	}
	if err := s.MayGivePerson(rights.Grant{Admin: true}); err != nil {
		return refused(err, "service")
	}
	for i, n := range b.NewPeopleHold {
		if p, _ := d.list.Lookup(n); p.Grave {
			return field("service.new_people_hold["+strconv.Itoa(i)+"]", "is_grave")
		}
	}
	return refused(s.MayGivePerson(rights.Grant{Names: b.NewPeopleHold}), "service.new_people_hold", b.NewPeopleHold...)
}

func (d *Door) rulesSave(ctx context.Context, in rulesSave) (SignInRulesRead, error) {
	who, err := callerOf(ctx)
	if err != nil {
		return SignInRulesRead{}, err
	}
	next := in.Body
	if next.Service.On {
		if _, err = d.typedService(next.Service); err != nil {
			return SignInRulesRead{}, err
		}
	}
	err = d.sealService(&next)
	if err != nil {
		return SignInRulesRead{}, err
	}
	decide := func(tx *bolttable.Tx, old, next *SignInRules) (err error) {
		c := &change{tx: tx, now: d.now()}
		if c.standing, err = d.stand(tx.Read(), who, c.now); err != nil {
			return err
		}
		if err := d.may(c.standing, rights.SignInSettings, c.now); err != nil {
			return err
		}
		if err := d.mayRules(c.standing, old, next); err != nil {
			return err
		}
		return c.note("sign_in.settings", entry{})
	}
	d.saving.Lock() // so that the save that came last is the one in use
	defer d.saving.Unlock()
	c, err := signInRules.Save(context.WithValue(ctx, withinKey{}, decide), d.db, settings.Save{By: whoText(who), Tag: string(in.Read), KeepSecrets: true}, next)
	if err != nil {
		return SignInRulesRead{}, settingsRefused(err)
	}
	if err := errors.Join(d.useRules(ctx, c.Value), d.tidy(ctx)); err != nil { // a shorter time ends sessions now, and for good
		return SignInRulesRead{}, err
	}
	return d.shownRules(ctx, c), nil
}

// The secret of the login service lies sealed in the file: whoever has only
// a copy of the accounts must not be able to speak for this app.
func (d *Door) sealService(v *SignInRules) error {
	text := v.Service.Secret.Text()
	if text == "" {
		return nil
	}
	sealed, err := d.sealer.Seal(servicePurpose, []byte(text))
	v.Service.Secret = settings.NewSecret(sealed)
	return err
}

func (d *Door) openService(v *SignInRules) error {
	sealed := v.Service.Secret.Text()
	if sealed == "" {
		return nil
	}
	text, err := d.sealer.Open(servicePurpose, sealed)
	v.Service.Secret = settings.NewSecret(string(text))
	return err
}

func (d *Door) typedService(s LoginService) (*service, error) {
	if d.home == "" {
		return nil, field("service.on", "needs_site")
	}
	n, err := d.newService(s)
	if err != nil {
		return nil, field("service.issuer", "no_login_service")
	}
	return n, nil
}

// rulesTry asks the login service, as it is typed in, how it works. Whether
// it takes the client and its secret shows only at a sign-in.
func (d *Door) rulesTry(ctx context.Context, in rulesTry) (api.None, error) {
	if err := d.read(ctx, rights.SignInSettings, func(tx *bolttable.ReadTx, s *standing) error {
		c, err := signInRules.In(tx)
		if err != nil {
			return err
		}
		return d.mayRules(s, &c.Value, &in.Body)
	}); err != nil {
		return api.None{}, err
	}
	if err := d.sealService(&in.Body); err != nil {
		return api.None{}, err
	}
	v, err := signInRules.Try(ctx, d.db, settings.Save{KeepSecrets: true}, in.Body)
	if err != nil {
		return api.None{}, settingsRefused(err)
	}
	if err = d.openService(&v); err != nil {
		return api.None{}, field("service.secret", "secret_needed") // it was sealed with another key
	}
	s, err := d.typedService(v.Service)
	if err != nil {
		return api.None{}, err
	}
	if _, err := s.ops(ctx); err != nil {
		d.log.WarnContext(ctx, "the login service that was tried cannot be used", "error", err)
		return api.None{}, api.Refuse(ServiceDown, "")
	}
	return api.None{}, nil
}

func whoText(c caller) string {
	switch {
	case c.server:
		return serverName
	case c.key != 0:
		return "key:" + strconv.FormatInt(c.key, 10)
	}
	return "person:" + strconv.FormatInt(c.person, 10)
}

func settingsRefused(err error) error {
	if errors.Is(err, settings.ErrStale) {
		return api.Refuse(api.Changed, "")
	}
	var bad settings.Faults
	if !errors.As(err, &bad) {
		return err
	}
	e := api.Refuse(api.InvalidRequest, "")
	for _, f := range bad {
		e.Fields = append(e.Fields, api.Field{Path: f.Path, Code: f.Code, Min: f.Min, Max: f.Max, Allowed: f.Allowed})
	}
	return e
}
