package door

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/onetime"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// service is the login service in use, found out about at its first use. It
// says who somebody is and, for an account to be made, whether they are in the
// group the settings name; never what they may do. Whoever runs it can become
// anybody it knows, but nobody more. Its second factor and its ways back in
// are its own affair.
type service struct {
	LoginService // the secret as it is, not sealed
	config       oidc.Config
	mu           sync.Mutex
	provider     *oidc.Provider
}

const (
	servicePath   = "/api/sign-in/service/return"
	serviceAnswer = 15 * time.Second

	maxServiceValue = 4096 // bytes of one value a service sends back
)

// newService is a login service to use. A sign-in begun with one is
// finished by no other, also not by one with the same settings.
func (d *Door) newService(s LoginService) (*service, error) {
	if d.home == "" {
		return nil, errors.New("door: a login service needs Options.Site, where it sends people back to")
	}
	n := &service{LoginService: s, config: oidc.Config{
		Name: s.Name, IssuerURL: s.Issuer, ClientID: s.ClientID, ClientSecret: access.NewSecret(s.Secret.Text()), RedirectURL: d.home + servicePath,
		HTTPClient: d.outward, FlowSealer: access.NewEphemeralSealer(), Now: d.now, Logger: d.log, Groups: s.Group != "", UserInfo: s.NewPeople,
	}}
	return n, n.config.Validate()
}

// inUse is the login service, or why there is none.
func (d *Door) inUse() (*service, error) {
	switch r := d.rules.Load(); {
	case !r.Service.On:
		return nil, api.Refuse(NoService, "")
	case r.service == nil:
		return nil, api.Refuse(ServiceDown, "")
	default:
		return r.service, nil
	}
}

// ops asks the service how it works, once.
func (s *service) ops(ctx context.Context) (wiring.OIDCOps, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider == nil {
		asking, stop := context.WithTimeout(ctx, serviceAnswer)
		defer stop()
		p, err := oidc.NewProvider(asking, s.config)
		if err != nil {
			return wiring.OIDCOps{}, err
		}
		s.provider = p
	}
	ops, _ := wiring.ResolveOIDC(oidc.Method(func() *oidc.Provider { return s.provider }))
	return ops, nil
}

// identity is a person at a login service.
type identity struct {
	Issuer  string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
}

func (i identity) key() [][]byte {
	if i == (identity{}) {
		return nil
	}
	return one([]byte(strconv.Itoa(len(i.Issuer)) + ":" + i.Issuer + i.Subject))
}

// SignInWays are the ways to sign in, for a page to show.
type SignInWays struct {
	SetUp    bool `json:"set_up"`   // Somebody has an account.
	Passkeys bool `json:"passkeys"` // They work at the address the page was opened under.
	// The login service's name; left out when there is none.
	Service string `json:"service,omitempty"`
	// Only admins sign in without it.
	ServiceOnly bool `json:"service_only"`
	PasswordMin int  `json:"password_min"` // The fewest characters of a new password.
	// A puzzle to solve while the person types; left out for a browser that
	// somebody signed in with before. Its answer goes beside the password.
	Puzzle string `json:"puzzle,omitempty"`
}

// ServiceBegin begins a sign-in with the login service.
type ServiceBegin struct {
	// A one-time code and the name it is for: whoever was added joins with
	// their account at the service instead of a password.
	Name string `json:"name,omitempty" max:"256"`
	Code string `json:"code,omitempty" max:"64"`
	// Prove it once more, before a fresh permission or a change of one's own
	// sign-in: the service asks for its password again.
	Again bool `json:"again,omitempty"`
	// The page to go on with; the start page when left out.
	To string `json:"to,omitempty" max:"512"`
}

// ServiceGo is where the browser goes next.
type ServiceGo struct {
	URL string `json:"url"`
}

type (
	serviceBegin  struct{ Body ServiceBegin }
	serviceReturn struct{ Query api.AnyQuery }
)

func (d *Door) ways(ctx context.Context, _ none) (SignInWays, error) {
	var w SignInWays
	_, w.Passkeys = d.site(ctx)
	if s := d.rules.Load().Service; s.On {
		w.Service, w.ServiceOnly = s.Name, s.Only
	}
	w.PasswordMin = access.PasswordMinLength
	if d.browserMark(api.Request(ctx), d.now()) == nil {
		w.Puzzle, _ = d.puzzles.Task() // in a second with too many the sign-in asks for one
	}
	return w, d.db.View(ctx, func(tx *bolttable.ReadTx) error {
		none, err := noPeople(tx)
		w.SetUp = !none
		return err
	})
}

// cookies hands the engine's cookies to package api.
type cookies struct{ h http.Header }

func (c cookies) Header() http.Header         { return c.h }
func (c cookies) Write(b []byte) (int, error) { return len(b), nil }
func (c cookies) WriteHeader(int)             {}

func (c cookies) send(ctx context.Context) error {
	set := (&http.Response{Header: c.h}).Cookies()
	errs := make([]error, 0, len(set))
	for _, k := range set {
		errs = append(errs, api.SetCookie(ctx, k))
	}
	return errors.Join(errs...)
}

func (d *Door) serviceGo(ctx context.Context, req wiring.OIDCBegin) (ServiceGo, error) {
	s, err := d.inUse()
	if err != nil {
		return ServiceGo{}, err
	}
	ops, err := s.ops(ctx)
	if err != nil {
		d.log.WarnContext(ctx, "the login service cannot be used", "error", err)
		return ServiceGo{}, api.Refuse(ServiceDown, "")
	}
	c := cookies{http.Header{}}
	to, err := ops.Begin(c, api.Request(ctx), d.cookie, req)
	if errors.Is(err, access.ErrOIDCFlowInvalid) {
		return ServiceGo{}, api.Refuse(ServiceFailed, "")
	}
	if err != nil {
		return ServiceGo{}, err
	}
	return ServiceGo{to}, c.send(ctx)
}

func (d *Door) serviceStart(ctx context.Context, in serviceBegin) (ServiceGo, error) {
	b := in.Body
	req := wiring.OIDCBegin{Intent: wiring.OIDCSignIn, Redirect: b.To}
	switch {
	case b.Code != "":
		name, err := access.NormalizeUsername(b.Name)
		digest, ok := onetime.Recognise(b.Code)
		if err != nil || !ok {
			return ServiceGo{}, api.Refuse(WrongSignIn, "")
		}
		if err := d.db.View(ctx, func(tx *bolttable.ReadTx) error {
			row, _, p, ok, err := d.codeFor(tx, digest, name, d.now())
			if err != nil {
				return err
			}
			return d.mayJoinByService(tx, &row, &p, ok)
		}); err != nil {
			return ServiceGo{}, err
		}
		req.Intent, req.InviteHash = wiring.OIDCInvite, digest[:]
	case b.Again:
		s, err := d.browserSession(ctx)
		if err != nil {
			return ServiceGo{}, err
		}
		req.Intent, req.SessionID, req.SessionDigest, req.UserID = wiring.OIDCStepUp, strconv.FormatInt(s.number, 10), s.secretMark(), s.Person
	}
	return d.serviceGo(ctx, req)
}

// mayJoinByService: a code that replaces only the password must not lead
// around the second factor somebody has.
func (d *Door) mayJoinByService(tx *bolttable.ReadTx, row *code, p *person, ok bool) error {
	if !ok {
		return api.Refuse(WrongSignIn, "")
	}
	if p.Grant.Admin {
		return api.Refuse(AdminNeedsOwn, "")
	}
	theirs, err := under(tx, passkeysByPerson, number(row.Person))
	if err == nil && !row.Whole && (p.Authenticator != "" || len(theirs) > 0) {
		err = api.Refuse(WrongSignIn, "This code replaces only the password. Use it with the second factor you have, or ask for a code that replaces both.")
	}
	return err
}

// secretMark is the same as long as the session has the same secret: it
// changes when the person signs in again.
func (e *session) secretMark() []byte {
	b, _ := hex.DecodeString(e.Hash)
	return b
}

type numbered struct {
	session
	number int64
}

// began reports whether e is the session flow was begun in, with no sign-in
// since.
func (e *numbered) began(flow *wiring.OIDCFlow) bool {
	return e.Person == flow.UserID && strconv.FormatInt(e.number, 10) == flow.SessionID && bytes.Equal(e.secretMark(), flow.SessionDigest)
}

// browserSession is the live session of the browser that asks, for a call
// that is public.
func (d *Door) browserSession(ctx context.Context) (n numbered, err error) {
	return n, d.db.View(ctx, func(tx *bolttable.ReadTx) error {
		n, err = d.sessionOf(ctx, tx, d.now())
		return err
	})
}

func (d *Door) sessionOf(ctx context.Context, tx *bolttable.ReadTx, now time.Time) (numbered, error) {
	token := d.cookie.ReadCookie(api.Request(ctx))
	if token == "" {
		return numbered{}, api.Refuse(ServiceFailed, "Sign in first.")
	}
	at, _ := api.ClientAddr(api.Request(ctx))
	id, e, found, err := find(tx, sessionsByHash, []byte(access.SessionHash(token).Reveal()))
	if err == nil && (!found || d.rules.Load().over(&e, at, now)) {
		err = api.Refuse(ServiceFailed, "The sign-in has ended meanwhile.")
	}
	return numbered{e, id}, err
}

func (d *Door) serviceLink(ctx context.Context, _ none) (ServiceGo, error) {
	var req wiring.OIDCBegin
	if err := d.read(ctx, rights.OwnSignIn, func(tx *bolttable.ReadTx, s *standing) error {
		e, _, err := sessions.Get(tx, s.session)
		req = wiring.OIDCBegin{Intent: wiring.OIDCLink, SessionID: strconv.FormatInt(s.session, 10), SessionDigest: e.secretMark(), UserID: s.id}
		return err
	}); err != nil {
		return ServiceGo{}, err
	}
	return d.serviceGo(ctx, req)
}

func (d *Door) serviceUnlink(ctx context.Context, _ none) (api.None, error) {
	return api.None{}, d.changeOwn(ctx, "service.unlinked", func(c *change, p *person) error {
		if p.Service == (identity{}) {
			return api.Refuse(NotLinked, "")
		}
		p.Service = identity{}
		return d.staysIn(c, p)
	})
}

// serviceBack takes the browser back from the service. It answers a page in
// any case: the one the person wanted, or the start page with ?sign_in= and
// the code of what went wrong.
func (d *Door) serviceBack(ctx context.Context, in serviceReturn) (api.Redirect, error) {
	to, err := d.serviceDone(ctx, in)
	if e, ok := errors.AsType[*api.Error](err); ok {
		return api.Redirect("/?sign_in=" + url.QueryEscape(e.Code.Name)), nil
	}
	return api.Redirect(to), err
}

func (d *Door) serviceDone(ctx context.Context, in serviceReturn) (string, error) {
	s, err := d.inUse()
	if err != nil {
		return "", err
	}
	ops, err := s.ops(ctx)
	if err != nil {
		d.log.WarnContext(ctx, "the login service cannot be used", "error", err)
		return "", api.Refuse(ServiceDown, "")
	}
	back := answered(url.Values(in.Query))
	c := cookies{http.Header{}}
	flow, claims, err := ops.Finish(c, api.Request(ctx), d.cookie, back)
	if sent := c.send(ctx); sent != nil {
		return "", sent
	}
	if err != nil {
		d.log.WarnContext(ctx, "a sign-in with the login service failed", "error", err)
		return "", api.Refuse(ServiceFailed, "")
	}
	if flow.Intent == wiring.OIDCLink {
		return flow.Redirect, d.linked(ctx, s, back.State, flow, identity(claims.Identity))
	}
	_, err = d.arrive(ctx, "signed_in.service", SignIn{}, func(c *change) (_ *proof, err error) {
		err = d.once(c, s, back.State)
		if err != nil {
			return nil, err
		}
		return d.knownByService(ctx, c, s, &flow, &claims)
	})
	return flow.Redirect, err
}

// answered is what the service sent the browser back with. An answer that
// says something twice counts as none: RFC 6749, 3.1.
func answered(q url.Values) access.OIDCCallback {
	back := access.OIDCCallback{State: q.Get("state"), Code: q.Get("code"), Error: q.Get("error")}
	for name, v := range q {
		if len(v) > 1 || len(v[0]) > maxServiceValue {
			back.Code, back.Error, back.Malformed = "", "", true
			if name == "state" {
				back.State = ""
			}
		}
	}
	return back
}

// provedAt is when somebody proved to the service once more who they are. The
// engine refuses a proof from before we asked.
func provedAt(claims *wiring.OIDCClaims, now time.Time) time.Time {
	if claims.AuthTime.After(now) { // its clock is a little ahead
		return now
	}
	return claims.AuthTime
}

// knownByService is the person the service named, as flow was begun for.
func (d *Door) knownByService(ctx context.Context, c *change, s *service, flow *wiring.OIDCFlow, claims *wiring.OIDCClaims) (*proof, error) {
	pr := &proof{whole: true, service: true}
	who := identity(claims.Identity)
	id, p, found, err := find(c.tx.Read(), peopleByService, who.key()[0])
	if err != nil {
		return nil, err
	}
	pr.id, pr.person = id, p
	switch flow.Intent {
	case wiring.OIDCInvite:
		err = d.joinByService(c, pr, onetime.Digest(flow.InviteHash), who)
		if err == nil && found && id != pr.id { // their own, after a restore, is none
			err = api.Refuse(IdentityTaken, "")
		}
		return pr, err
	case wiring.OIDCStepUp:
		if err := d.provedAgain(ctx, c, flow, id); err != nil {
			return nil, err
		}
		pr.sure = provedAt(claims, c.now)
	case wiring.OIDCSignIn:
		if !found && s.takes(d.log, claims) {
			return pr, c.newByService(pr, who, claims.PreferredUsername, d.newPeopleHold(s))
		}
	}
	if !found || p.Off || p.Asleep {
		return nil, api.Refuse(NotKnown, "")
	}
	return pr, nil
}

// provedAgain is nil when id, 0 for nobody, is who is signed in and began
// flow to prove it once more.
func (d *Door) provedAgain(ctx context.Context, c *change, flow *wiring.OIDCFlow, id int64) error {
	now, err := d.sessionOf(ctx, c.tx.Read(), c.now)
	if err == nil && (id != now.Person || !now.began(flow)) {
		err = api.Refuse(ServiceFailed, "The service knows you as somebody else.")
	}
	return err
}

func (d *Door) joinByService(c *change, pr *proof, digest onetime.Digest, who identity) error {
	tx := c.tx.Read()
	row, found, err := codes.Get(tx, digest[:])
	if err != nil {
		return err
	}
	var p person
	ok := false
	if found {
		if p, ok, err = people.Get(tx, row.Person); err != nil {
			return err
		}
	}
	if ok {
		if _, _, p, ok, err = d.codeFor(tx, digest, p.Name, c.now); err != nil {
			return err
		}
	}
	if err := d.mayJoinByService(tx, &row, &p, ok); err != nil {
		return err
	}
	pr.id, pr.person, pr.changed = row.Person, p, true
	pr.Service, pr.Asleep = who, false
	if row.Whole {
		pr.Authenticator, pr.Saved, pr.Password = "", nil, ""
		return c.dropPasskeys(pr.id)
	}
	return nil
}

// takes reports whether somebody new gets an account.
func (s *service) takes(log *slog.Logger, claims *wiring.OIDCClaims) bool {
	if !s.NewPeople || s.Group == "" {
		return s.NewPeople
	}
	theirs := claims.Strings["groups"]
	in := slices.Contains(theirs, s.Group)
	if !in {
		log.Info("somebody new was not let in: the login service does not name them as a member of the group in the settings", "groups_it_named", len(theirs))
	}
	return in
}

// newPeopleHold is what the settings give a new person, less what the app no
// longer has or has made grave since.
func (d *Door) newPeopleHold(s *service) grant {
	return grant{Names: slices.DeleteFunc(slices.Clone(s.NewPeopleHold), func(n string) bool {
		p, known := d.list.Lookup(n)
		return !known || p.Grave
	})}
}

// newByService makes an account for somebody only the service knows.
func (c *change) newByService(pr *proof, who identity, wanted string, g grant) error {
	name, err := access.NormalizeUsername(wanted)
	if err != nil || len(name) > maxName*4 {
		return api.Refuse(NotKnown, "")
	}
	pr.id = newID()
	pr.person = person{Name: name, Shown: name, Handle: access.GenerateWebAuthnHandle(), Made: c.now, Service: who, Grant: g}
	pr.MadeBy = maker{Person: pr.id}
	if err := people.Insert(c.tx, pr.id, &pr.person); errors.Is(err, bolttable.ErrConflict) {
		return api.Refuse(NameTaken, "") // never the account that has it: anybody can call themselves so
	} else if err != nil {
		return err
	}
	return c.note("person.added", entry{By: pr.MadeBy, Person: pr.id, Name: name})
}

// once lets an answer of the service count a single time, and only while s
// is still the service in use.
func (d *Door) once(c *change, s *service, state string) error {
	if d.rules.Load().service != s {
		return api.Refuse(ServiceFailed, "The login service was changed meanwhile.")
	}
	err := spent.Insert(c.tx, []byte(access.HexSHA256("service "+state)), &ends{At: c.now.Add(time.Hour)})
	if errors.Is(err, bolttable.ErrExists) {
		return api.Refuse(ServiceFailed, "")
	}
	return err
}

func (d *Door) linked(ctx context.Context, s *service, state string, flow wiring.OIDCFlow, who identity) error { //nolint:gocritic // read once
	d.saving.RLock()
	defer d.saving.RUnlock()
	var own *change
	if err := d.change(ctx, func(c *change) error {
		own = c
		if err := d.once(c, s, state); err != nil {
			return err
		}
		if err := d.maySaveLink(ctx, c, &flow); err != nil {
			return err
		}
		return d.changeOwnIn(c, "service.linked", func(_ *change, p *person) error {
			_, _, taken, err := find(c.tx.Read(), peopleByService, who.key()[0])
			if err == nil && taken {
				err = api.Refuse(IdentityTaken, "")
			}
			p.Service = who
			return err
		})
	}); err != nil {
		return err
	}
	return d.remember(ctx, own.id, &own.person, own.now)
}

// maySaveLink is nil when flow comes back to the session that began it and
// the person may still change their sign-in.
func (d *Door) maySaveLink(ctx context.Context, c *change, flow *wiring.OIDCFlow) error {
	now, err := d.sessionOf(ctx, c.tx.Read(), c.now)
	if err != nil {
		return err
	}
	if !now.began(flow) {
		return api.Refuse(ServiceFailed, "The sign-in has changed meanwhile.")
	}
	if c.standing, err = d.stand(c.tx.Read(), caller{session: now.number, at: now.from()}, c.now); err != nil {
		return err
	}
	return d.may(c.standing, rights.OwnSignIn, c.now) // the proof may be too old by now
}
