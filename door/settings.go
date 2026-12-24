package door

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/cplieger/access"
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
	// Where a sign-in stays fresh for longer: address ranges such as
	// 192.168.1.0/24. Signing in itself is the same everywhere.
	Networks []string `json:"networks" max:"32"`
	// How long a sign-in is fresh there, in minutes.
	FreshThere int `json:"fresh_there" min:"10" max:"1440" form:"minutes"`
	// How long it is fresh anywhere else, in minutes. Changing one's own
	// sign-in always asks again.
	FreshElsewhere int          `json:"fresh_elsewhere" min:"1" max:"60" form:"minutes"`
	Service        LoginService `json:"service"`
}

// LoginService is a login service of one's own, such as Authentik. Only an
// admin may change it: whoever runs it can become anybody it knows.
type LoginService struct {
	On       bool            `json:"on"`
	Name     string          `json:"name" max:"64"` // Shown on the button.
	Issuer   string          `json:"issuer" max:"512" form:"address"`
	ClientID string          `json:"client_id" max:"256"`
	Secret   settings.Secret `json:"secret" for:"issuer"`
	// People who are no admin sign in with it and in no other way.
	Only bool `json:"only"`
	// Whoever it knows gets an account, without any permission.
	NewPeople bool `json:"new_people"`
}

var (
	allSettings = bolttable.Must(settings.New(kept, "access.settings"))
	signInRules = bolttable.Must(settings.Define(allSettings, "sign_in", settings.Options[SignInRules]{
		About: "How people sign in.", Read: rights.SignInSettings, Edit: rights.SignInSettings,
		Default: SignInRules{SecondFactor: true, Networks: []string{}, FreshThere: 12 * 60, FreshElsewhere: 10},
		Check: func(_ context.Context, _, next *SignInRules) (bad []settings.Fault) {
			for i, n := range next.Networks {
				if p, err := netip.ParsePrefix(n); err != nil || p.Bits() == 0 || p != p.Masked() {
					bad = append(bad, settings.Fault{Path: "networks[" + strconv.Itoa(i) + "]", Code: "no_network"})
				}
			}
			return bad
		},
	}))
)

// rules are the settings as they are used.
type rules struct {
	SignInRules
	networks []netip.Prefix
}

func (d *Door) useRules(v SignInRules) error {
	r := &rules{SignInRules: v}
	for _, n := range v.Networks {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			return err
		}
		r.networks = append(r.networks, p)
	}
	s := v.Service
	if !s.On {
		d.rules.Store(r)
		return d.UseService(nil)
	}
	err := d.UseService(d.serviceOf(s))
	if err == nil {
		d.rules.Store(r)
	}
	return err
}

// readRules takes the stored settings into use. A login service that cannot
// be used any more, say because the app has no address now, is left out with
// a warning: admins can sign in without it and repair it.
func (d *Door) readRules(ctx context.Context) error {
	c, err := signInRules.Read(ctx, d.db)
	if err != nil {
		return err
	}
	if err := d.useRules(c.Value); err != nil {
		d.log.WarnContext(ctx, "the login service in the settings cannot be used", "error", err)
		c.Value.Service.On = false
		return d.useRules(c.Value)
	}
	return nil
}

func (d *Door) serviceOf(s LoginService) *Service {
	return &Service{Name: s.Name, Issuer: s.Issuer, ClientID: s.ClientID, Secret: access.NewSecret(s.Secret.Text()), Only: s.Only, NewPeople: s.NewPeople, Client: d.outward}
}

// near reports whether a request comes from a network an admin named. An
// address that cannot be told is on none.
func (r *rules) near(at netip.Addr, ok bool) bool {
	return ok && slices.ContainsFunc(r.networks, func(p netip.Prefix) bool { return p.Contains(at.Unmap()) })
}

func (r *rules) freshFor(near bool) time.Duration {
	if near {
		return time.Duration(r.FreshThere) * time.Minute
	}
	return time.Duration(r.FreshElsewhere) * time.Minute
}

// SignInRulesRead is the settings with what a person needs to change them.
type SignInRulesRead struct {
	SignInRules
	Tag_ string `json:"tag"` // Send it as If-Match with a save.
	// The network this request comes from, to add it; left out when it
	// cannot be told.
	Here string `json:"here,omitempty"`
	// Named networks that are not private: everybody there counts, and a
	// provider may give the range to somebody else.
	Public []string `json:"public_networks"`
}

// Tag changes with the content.
func (r SignInRulesRead) Tag() string { return r.Tag_ }

type (
	rulesSave struct {
		Read api.IfMatch
		Body SignInRules
	}
	rulesTry struct{ Body SignInRules }
)

func (d *Door) shownRules(ctx context.Context, c settings.Current[SignInRules]) SignInRulesRead {
	out := SignInRulesRead{SignInRules: c.Shown(), Tag_: c.Tag, Public: []string{}}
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
	if err := d.Check(ctx, rights.SignInSettings); err != nil {
		return SignInRulesRead{}, err
	}
	c, err := signInRules.Read(ctx, d.db)
	return d.shownRules(ctx, c), err
}

// mayRules refuses a change of the login service to whoever is no admin.
func (d *Door) mayRules(ctx context.Context, next *SignInRules) error {
	return d.read(ctx, rights.SignInSettings, func(tx *bolttable.ReadTx, s *standing) error {
		c, err := signInRules.In(tx)
		if err != nil {
			return err
		}
		old, now := c.Value.Service, next.Service
		sent := now.Secret.Value != nil || now.Secret.Clear
		old.Secret, now.Secret = settings.Secret{}, settings.Secret{}
		if !sent && old.On == now.On && old.Name == now.Name && old.Issuer == now.Issuer && old.ClientID == now.ClientID && old.Only == now.Only && old.NewPeople == now.NewPeople {
			return nil
		}
		return refused(s.MayGivePerson(rights.Grant{Admin: true}), "service")
	})
}

func (d *Door) rulesSave(ctx context.Context, in rulesSave) (SignInRulesRead, error) {
	who, err := callerOf(ctx)
	if err != nil {
		return SignInRulesRead{}, err
	}
	next := in.Body
	if err := d.mayRules(ctx, &next); err != nil {
		return SignInRulesRead{}, err
	}
	if next.Service.On {
		if err := d.validService(next.Service); err != nil {
			return SignInRulesRead{}, err
		}
	}
	c, err := signInRules.Save(ctx, d.db, settings.Save{By: whoText(who), Tag: string(in.Read), KeepSecrets: true}, next)
	if err != nil {
		return SignInRulesRead{}, settingsRefused(err)
	}
	if err := d.useRules(c.Value); err != nil {
		return SignInRulesRead{}, err
	}
	return d.shownRules(ctx, c), d.save(ctx, api.SignedIn, func(c *change) error { return c.note("sign_in.settings", entry{}) })
}

func (d *Door) validService(s LoginService) error {
	if d.home == "" {
		return field("service.on", "needs_site")
	}
	if _, err := d.newService(d.serviceOf(s)); err != nil {
		return field("service.issuer", "no_login_service")
	}
	return nil
}

// rulesTry asks the login service whether it works as it is typed in.
func (d *Door) rulesTry(ctx context.Context, in rulesTry) (api.None, error) {
	if err := d.mayRules(ctx, &in.Body); err != nil {
		return api.None{}, err
	}
	v, err := signInRules.Try(ctx, d.db, settings.Save{KeepSecrets: true}, in.Body)
	if err != nil {
		return api.None{}, settingsRefused(err)
	}
	if err := d.validService(v.Service); err != nil {
		return api.None{}, err
	}
	s, err := d.newService(d.serviceOf(v.Service))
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
		return "server"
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
