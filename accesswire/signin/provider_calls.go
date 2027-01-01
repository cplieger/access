package signin

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/sqlitestore/settings"
	"github.com/cplieger/go/storewire/settingsapi"
)

// What a save of the login service answers.
const (
	// CodeProviderNoAddress: the app has no address, so there is no way back from the
	// login service; or the address is taken away while the login service is on.
	CodeProviderNoAddress errcode.Code = "provider_needs_address"
	// CodeProviderNeeded: the app takes its people from the login service alone, or
	// first, so it cannot be switched off.
	CodeProviderNeeded errcode.Code = "provider_needed_by_mode"
	// CodeProviderUsersForAll: everybody from the login service would manage users.
	CodeProviderUsersForAll errcode.Code = "provider_users_for_everybody"
	// CodeProviderEverybody warns that everybody the login service lets through gets
	// an account.
	CodeProviderEverybody errcode.Code = "provider_admits_everybody"
	// CodeProviderLockedOut warns that somebody loses their only way in.
	CodeProviderLockedOut errcode.Code = "provider_people_locked_out"
	// CodeProviderReturn warns at the address that the login service has to learn the
	// new way back.
	CodeProviderReturn errcode.Code = "provider_new_return_address"
)

func providerSpecs() map[errcode.Code]string {
	return map[errcode.Code]string{
		CodeProviderNoAddress:   "Give the app an address first. While the login service is on, keep it.",
		CodeProviderNeeded:      "Let people sign in here too first, then switch the login service off.",
		CodeProviderEverybody:   "Everybody whom the login service lets into this app gets an account here. Name the groups that get in where that is too many.",
		CodeProviderUsersForAll: "Give this right to a group.",
		CodeProviderLockedOut:   "Give those people a temporary password after the change, or let them set a password or a passkey before it.",
		CodeProviderReturn:      "Enter the new return address at the login service. Nobody can sign in through it until then.",
	}
}

// provider judges a save of the login service by what the app has and by what it
// takes from people. It asks the login service nothing.
func (c calls) provider(ctx context.Context, q sqlitestore.Queryer, f *settingsapi.Findings, now *Provider) error {
	var refused refusal
	checkProvider(&refused, now)
	if now.Enabled && bool(refused) {
		return nil // at its field by the section's own check, or stored so, and then nobody gets in
	}
	tx, ok := q.(*sqlitestore.Tx)
	if !ok {
		return errStore
	}
	address, err := c.set.Address(ctx, tx)
	if err != nil {
		return err
	}
	if now.Enabled {
		if address.Address == "" {
			f.Refuse("enabled", CodeProviderNoAddress, "enabled")
			return nil
		}
		c.rightsFit(f, now)
	}
	return c.providerTakes(ctx, tx, f, address, now)
}

// providerTakes judges now by the rules that follow from it, for an app at address.
func (c calls) providerTakes(ctx context.Context, tx *sqlitestore.Tx, f *settingsapi.Findings, address Address, now *Provider) error {
	factors, err := c.set.factorsIn(ctx, tx)
	if err != nil {
		return err
	}
	rules, err := c.set.rulesOf(address, factors.Value, c.counting(now))
	if err != nil {
		return err
	}
	in := accessdb.In(tx)
	err = c.accounts.CheckRules(ctx, in, rules)
	if e, is := errors.AsType[*account.RulesError](err); is && e.Field == "OIDC" {
		f.Refuse("enabled", CodeProviderNeeded) // also where the page shows "off" for a value nobody can read
		return nil
	}
	if err != nil {
		return err
	}
	takes, err := c.accounts.RulesImpact(ctx, in, rules)
	if err != nil {
		return err
	}
	f.WarnCount(CodeProviderLockedOut, takes.LockedOut)
	if now.Enabled && now.NewAccounts && len(now.Admit) == 0 {
		f.Warn(CodeProviderEverybody)
	}
	return nil
}

// refusal is a [settings.Findings] that knows only whether there is one.
type refusal bool

func (r *refusal) Refuse(string, errcode.Code, ...string) { *r = true }

func (r *refusal) RefuseRange(string, errcode.Range, ...string) { *r = true }

// rightsFit refuses a right the app does not have, and accounts that could do
// nothing.
func (c calls) rightsFit(f *settingsapi.Findings, v *Provider) {
	unknown := func(list, dependsOn string, all RightNames) {
		for i, name := range all {
			if !c.has(name) {
				f.Refuse(entry(list, i), errcode.FieldEnum, dependsOn)
			}
		}
	}
	unknown("rights", "rights", v.Rights)
	for i, g := range v.GroupRights {
		unknown(entry("group_rights", i)+".rights", "group_rights", g.Rights)
	}
	if v.NewAccounts && len(v.Rights) == 0 && slices.ContainsFunc(c.accounts.Rights(), forPeople) {
		f.Refuse("rights", errcode.FieldRequired, "rights", "new_accounts", "enabled")
	}
}

func (c calls) has(name RightName) bool {
	return slices.ContainsFunc(c.accounts.Rights(), func(r account.Right) bool { return r.Name == string(name) && forPeople(r) })
}

// forPeople reports whether somebody from a login service can be given r.
func forPeople(r account.Right) bool { return !r.KeysOnly }

// counting is v without the rights that an update of the app took away. They give
// nobody anything, and a save of the address or the factors is not refused for them.
func (c calls) counting(v *Provider) *Provider {
	known := func(all RightNames) RightNames {
		return slices.DeleteFunc(slices.Clone(all), func(n RightName) bool { return !c.has(n) })
	}
	out := *v
	out.Rights, out.GroupRights = known(v.Rights), slices.Clone(v.GroupRights)
	for i := range out.GroupRights {
		out.GroupRights[i].Rights = known(out.GroupRights[i].Rights)
	}
	out.NewAccounts = v.NewAccounts && (len(out.Rights) > 0 || len(c.accounts.Rights()) == 0)
	return &out
}

// providerRow is the row of the section, for an app of many people or of one.
func (c calls) providerRow() settingsapi.Row {
	const title = "Login service"
	owners := []*httpwire.Owner{owner.Owner}
	if one := c.set.login.one; one != nil {
		return &settingsapi.Section[OwnProvider, ProviderSecrets]{
			Section: one, Title: title, Codes: []errcode.Code{CodeProviderNoAddress, CodeProviderNeeded}, Warns: []errcode.Code{CodeProviderLockedOut}, Owners: owners,
			Saved: noted[OwnProvider](c, "provider_changed"),
			Rule: func(ctx context.Context, q sqlitestore.Queryer, f *settingsapi.Findings, _ *OwnProvider, now OwnProvider) error {
				next := now.whole()
				return c.provider(ctx, q, f, &next)
			},
		}
	}
	return &settingsapi.Section[Provider, ProviderSecrets]{
		Section: c.set.login.many, Title: title, Owners: owners,
		Codes: []errcode.Code{CodeProviderNoAddress, CodeProviderNeeded, CodeProviderUsersForAll}, Warns: []errcode.Code{CodeProviderLockedOut, CodeProviderEverybody},
		Saved: noted[Provider](c, "provider_changed"),
		Rule: func(ctx context.Context, q sqlitestore.Queryer, f *settingsapi.Findings, _ *Provider, now Provider) error {
			return c.provider(ctx, q, f, &now)
		},
	}
}

// ProviderTest is the body of signin.provider.test: the values on the page, saved or
// not. An app for one person has [OwnProviderTest].
type ProviderTest struct {
	Value Provider `json:"value"`
	// Secrets has the secret when it was typed. One left out is the stored one.
	Secrets ProviderSecrets `json:"secrets,omitzero"`
}

// OwnProviderTest is ProviderTest in an app for one person.
type OwnProviderTest struct {
	Value   OwnProvider     `json:"value"`
	Secrets ProviderSecrets `json:"secrets,omitzero"`
}

// ProviderTested is how a test went.
type ProviderTested struct {
	Outcome ProviderOutcome `json:"outcome"`
	// Help says in a sentence what helps, empty when it works.
	Help string `json:"help"`
	// Finds is what the login service says it can do, once it has been reached.
	Finds ProviderFinds `json:"finds"`
}

// ProviderFinds is what a login service names in its discovery document. A false
// is no fault: some do more than they name.
type ProviderFinds struct {
	// Groups is a scope named as groups_claim.
	Groups bool `json:"groups"`
	// LastingKey is a key by which the app can ask later whether somebody is still
	// there.
	LastingKey bool `json:"lasting_key"`
}

// ProviderOutcome is how a test went, and why a login service cannot be used now.
type ProviderOutcome string

const (
	// ProviderWorks is a login service that was reached and knows the app.
	ProviderWorks ProviderOutcome = "works"
	// ProviderUnclear is one that does not say whether it knows the app.
	ProviderUnclear ProviderOutcome = "client_unclear"
	// ProviderClientRefused is one that knows no such client, or another secret.
	ProviderClientRefused ProviderOutcome = "client_refused"
	// ProviderUnreachable is an address where nothing answers, or a fault.
	ProviderUnreachable ProviderOutcome = "unreachable"
	// ProviderCertificate is a certificate that the app does not trust.
	ProviderCertificate ProviderOutcome = "certificate"
	// ProviderWrongAddress is an address where something else answers.
	ProviderWrongAddress ProviderOutcome = "wrong_address"
	// ProviderSecretLost is a stored secret that does not open any more.
	ProviderSecretLost ProviderOutcome = "secret_lost"
	// ProviderUnreadable is a stored value that this version does not take.
	ProviderUnreadable ProviderOutcome = "unreadable"
	// ProviderNoAddress is an app that has no address any more.
	ProviderNoAddress ProviderOutcome = "no_address"
)

// Values are the outcomes.
func (ProviderOutcome) Values() []string {
	return []string{string(ProviderWorks), string(ProviderUnclear), string(ProviderClientRefused), string(ProviderUnreachable), string(ProviderCertificate), string(ProviderWrongAddress), string(ProviderSecretLost), string(ProviderUnreadable), string(ProviderNoAddress)}
}

func (o ProviderOutcome) help() string {
	switch o {
	case ProviderUnclear:
		return "The login service answers, and does not say whether it knows this app. Sign in through it once to be sure."
	case ProviderClientRefused:
		return "The login service refuses this app: the client ID or the secret is another, or the return address is not entered there. Compare all three with its page for this app."
	case ProviderUnreachable:
		return "Nothing answers at this address, or it answers with a fault. Check the address, and whether the app can reach it from where it runs."
	case ProviderCertificate:
		return "The certificate of the login service is not for this name, has run out, or comes from an authority the app does not know. Put your own authority into the field."
	case ProviderWrongAddress:
		return "What answers there does not say that it is the login service of this address. Copy the address that your login service names as issuer, to the last slash."
	case ProviderSecretLost:
		return "The saved secret does not open any more, since the app has another key. Type it once more."
	case ProviderUnreadable:
		return "A value of this page cannot be read any more. Look through them, and save the page."
	case ProviderNoAddress:
		return "The app has no address, so there is no way back from the login service. Give it one."
	default:
		return ""
	}
}

// providerTestRow is signin.provider.test.
func (c calls) providerTestRow(a *httpwire.Adapter, save httpwire.Access) {
	const row = name + ".provider.test"
	request := reflect.TypeFor[ProviderTest]()
	binding := httpwire.Bind(row, func(ctx context.Context, in httpwire.Call[httpwire.None, httpwire.None, ProviderTest, httpwire.None]) (ProviderTested, error) {
		in.Body.Value.Enabled = true // what a test needs is what the login service needs
		return testProvider(ctx, c, c.set.login.many, in.Body.Value, in.Body.Value, in.Body.Secrets)
	})
	if one := c.set.login.one; one != nil {
		request = reflect.TypeFor[OwnProviderTest]()
		binding = httpwire.Bind(row, func(ctx context.Context, in httpwire.Call[httpwire.None, httpwire.None, OwnProviderTest, httpwire.None]) (ProviderTested, error) {
			in.Body.Value.Enabled = true
			return testProvider(ctx, c, one, in.Body.Value, in.Body.Value.whole(), in.Body.Secrets)
		})
	}
	a.Endpoints = append(a.Endpoints, httpwire.Endpoint{
		Name: row, Method: "POST", Path: "/" + name + "/provider/test", Access: save, Adapter: a.Name,
		Owners:      []*httpwire.Owner{settingsapi.Owner(), owner.Owner},
		Codes:       append([]errcode.Code{httpwire.CodeInvalidBody, httpwire.CodeRateLimited, CodeProviderNoAddress, CodeProviderUsersForAll}, owner.codes()...),
		Summary:     "Test the login service",
		Description: "Asks the login service with the values on the page whether it knows this app, saves nothing, and answers within half a minute how it went. One at a time, and ten an hour.",
		Request:     request, Response: reflect.TypeFor[ProviderTested](),
	})
	a.Bindings = append(a.Bindings, binding)
}

func testProvider[T any](ctx context.Context, c calls, section *settings.Section[T], body T, v Provider, typed ProviderSecrets) (ProviderTested, error) {
	ctx, cancel := context.WithTimeout(ctx, testTime)
	defer cancel()
	l := c.set.login
	db, err := c.set.file()
	if err != nil {
		return ProviderTested{}, err
	}
	leave, wait := l.tests.enter(time.Now())
	if wait > 0 {
		return ProviderTested{}, &httpwire.Error{Code: httpwire.CodeRateLimited, RetryAfter: wait}
	}
	defer leave()
	var w *wantedProvider
	// Who asks, the secret, and the line that says where it goes are one step of the store.
	err = db.Save(ctx, func(ctx context.Context, tx *sqlitestore.Tx) (err error) {
		if w, err = wantedToTest(ctx, tx, c, section, body, &v, typed); err != nil || w.cannot != "" {
			return err
		}
		return c.log(ctx, tx, "provider_tested", issuerAt(w.key.issuer))
	})
	if bad, is := errors.AsType[errcode.FieldErrors](err); is {
		return ProviderTested{}, inValue(bad)
	}
	if err != nil {
		return ProviderTested{}, err
	}
	l.tests.count(time.Now())
	out := l.try(ctx, w, string(v.GroupsClaim))
	c.set.log().InfoContext(ctx, "access.oidc.provider_tested", "issuer", w.key.issuer, "outcome", string(out.Outcome))
	if out.Outcome == ProviderWorks || out.Outcome == ProviderUnclear {
		l.again()
	}
	return out, nil
}

// issuerAt is a login service in the security log: its path can hold what is nobody's to
// read, and the log takes 256 bytes.
func issuerAt(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil || len(u.Scheme)+len("://")+len(u.Host) > 256 {
		return "an address that cannot stand here"
	}
	return u.Scheme + "://" + u.Host
}

// wantedToTest is the login service on the page, for whoever may save it.
func wantedToTest[T any](ctx context.Context, tx *sqlitestore.Tx, c calls, section *settings.Section[T], body T, v *Provider, typed ProviderSecrets) (*wantedProvider, error) {
	p, _ := accesswire.Principal(ctx)
	if err := c.accounts.RequireRightIn(ctx, accessdb.In(tx), p, access.RightSignIn); err != nil {
		return nil, err
	}
	address, err := c.set.Address(ctx, tx)
	if err != nil {
		return nil, err
	}
	if address.Address == "" {
		return nil, invalid(errcode.Field{Path: "value.enabled", Code: CodeProviderNoAddress})
	}
	_, secrets, err := section.Try(ctx, tx, settings.Input[T]{Value: body, Secrets: map[string]settings.SecretChange{secretClient: settings.Replace(typed.ClientSecret.Secret)}})
	if err != nil {
		return nil, err
	}
	w := c.set.login.want(c.set, v, secrets[secretClient], address.Address)
	_, is, err := section.Secret(ctx, tx, secretClient)
	if is == settings.Again && typed.ClientSecret.IsZero() {
		w.cannot = ProviderSecretLost
	}
	return w, err
}

func (l *loginService) try(ctx context.Context, w *wantedProvider, groups string) ProviderTested {
	if w.cannot != "" {
		return ProviderTested{Outcome: w.cannot, Help: w.cannot.help()}
	}
	p, err := oidc.NewProvider(ctx, w.config)
	if err != nil {
		o := outcomeOf(err)
		return ProviderTested{Outcome: o, Help: o.help()}
	}
	o := ProviderUnclear
	switch p.CheckClient(ctx) {
	case oidc.ClientKnown:
		o = ProviderWorks
	case oidc.ClientRefused:
		o = ProviderClientRefused
	case oidc.ClientUnreached:
		o = ProviderUnreachable
	case oidc.ClientUnclear:
	}
	return ProviderTested{Outcome: o, Help: o.help(), Finds: ProviderFinds{Groups: groups != "" && p.Lists(groups), LastingKey: p.Lists("offline_access")}}
}
