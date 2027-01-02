package signin

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/accesswire/internal/caller"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/urlform"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/storewire/settingsapi"
)

// What a save of the address answers at a field, and what it warns of.
const (
	// CodeAddressElsewhere: the page was opened by another name than the one it
	// saves.
	CodeAddressElsewhere errcode.Code = "address_opened_elsewhere"
	// CodeAddressHidden: the browser has the name, and the app was called by
	// another: a proxy between them does not pass it on.
	CodeAddressHidden errcode.Code = "address_hidden_by_proxy"
	// CodeAddressByName: the address is taken away by somebody who came by a name.
	CodeAddressByName errcode.Code = "address_needs_number"
	// CodeAddressDropped: the old address is missing among the other names.
	CodeAddressDropped errcode.Code = "address_old_name_missing"
	// CodeAddressShuts: the app would not answer any more to the name that the page
	// was opened by.
	CodeAddressShuts errcode.Code = "address_shuts_this_page"
	// CodePasskeysStop warns that passkeys belong to the old address.
	CodePasskeysStop errcode.Code = "address_passkeys_stop"
	// CodePeopleLockedOut warns that somebody loses their only way in.
	CodePeopleLockedOut errcode.Code = "address_people_locked_out"
	// CodeOwnerNeedsFactor: an owner could not sign in any more under the second
	// factor for everybody.
	CodeOwnerNeedsFactor errcode.Code = "factors_owner_needs_one"
	// CodeYoursFirst: the owner who saves has no second factor themselves.
	CodeYoursFirst errcode.Code = "factors_yours_first"
	// CodeSignInAgain warns that whoever signed in with a password alone is signed
	// out.
	CodeSignInAgain errcode.Code = "factors_sign_in_again"
	// CodeNoOtherWayIn warns that somebody has nothing but what the save takes.
	CodeNoOtherWayIn errcode.Code = "factors_people_locked_out"
)

func codeSpecs() map[errcode.Code]httpwire.Spec {
	out, all := map[errcode.Code]httpwire.Spec{}, map[errcode.Code]string{
		CodeAddressElsewhere: "Open the app under the new address, and save the address there.",
		CodeAddressHidden:    "The proxy in front of the app hides the name people open the app by. Set the proxy up to pass on the Host header, with the port, and save again.",
		CodeAddressByName:    "Open the app by its IP address in your network, and remove the address there.",
		CodeAddressDropped:   "Save the new address with the old address still among the other names. Remove the old address in a later save, once nobody uses it any more.",
		CodeAddressShuts:     "Keep the name you opened this page by. To remove that name, open the app by one of its other names first.",
		CodePasskeysStop:     "Passkeys belong to the address they were made for. Tell people to make new ones after the change.",
		CodePeopleLockedOut:  "Give those people a temporary password after the change. It leads to a new passkey, or to a password where everybody may use one. An app without an address has no passkeys, so let everybody use a password first.",
		CodeOwnerNeedsFactor: "Let each owner set up an authenticator app first. A passkey does not work when the app is opened by its IP address.",
		CodeYoursFirst:       "Set up your own authenticator app first, then ask everybody for a second factor.",
		CodeSignInAgain:      "Whoever signed in with a password alone signs in once more, with the second factor.",
		CodeMailInClear:      "Choose an encryption, or leave the username empty if the mail server asks for none.",
		CodeMailNoPassword:   "Type the password that belongs to this username at the mail server.",
		CodeMailNoAddress:    "Give the app an address. Each link in a mail begins with that address, so without one the app sends nothing but the test mail.",
		CodeNoOtherWayIn:     "Let those people make a passkey before the change, or give them a temporary password after it. A passkey needs the app to have an address.",
	}
	maps.Copy(all, providerSpecs())
	for code, say := range all {
		out[code] = httpwire.Spec{Status: http.StatusUnprocessableEntity, NoEffect: true, Remediation: say}
	}
	return out
}

// Adapter answers the calls, for the Adapters of the app's table: signin.address,
// signin.factors, signin.stay and, with [Config.Pages], signin.mail, each to read, to
// save and to check a save before it, and signin.mail.test. An owner saves, in a session of
// their own after a recent full sign-in, or by an API key they ticked access.RightSignIn
// on ([accesswire.SignInAccess]). others are the app's own sets of settings: a table takes one adapter of
// [settingsapi] alone, so this one answers for them too.
func (s *Set) Adapter(accounts *account.Service, others ...settingsapi.Set) (*httpwire.Adapter, error) {
	both := []string{accesswire.SchemeSession, accesswire.SchemeKey}
	c := calls{s, accounts}
	save := accesswire.SignInAccess()
	rows, err := c.rows()
	if err != nil {
		return nil, err
	}
	a, err := settingsapi.Adapter(append([]settingsapi.Set{{
		Name: name, Settings: s.all, File: s.file, Saving: c.owner, Noted: c.noted, Landed: s.landed,
		Codes: owner.codes(), Owners: []*httpwire.Owner{owner.Owner},
		Read: httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: s.cfg.ReadRight},
		Save: save,
		Who:  who,
		May: func(ctx context.Context, right string) bool {
			p, ok := accesswire.Principal(ctx)
			return ok && p.May(right)
		},
		Rows: append(rows, s.cfg.Rows...),
	}}, others...)...)
	if err != nil {
		return nil, err
	}
	if s.mail != nil {
		c.testRow(a, save)
	}
	if s.login != nil {
		c.providerTestRow(a, save)
	}
	for i := range a.Endpoints {
		if e := &a.Endpoints[i]; strings.HasPrefix(e.Name, name+".") && e.Method != http.MethodGet && e.Access.Scope != access.RightSignIn && e.Access.Scope != access.RightOwner {
			return nil, fmt.Errorf("signin: %s asks for the right %q; this page is an owner's, so leave SaveRight of the row empty", e.Name, e.Access.Scope)
		}
	}
	specs := codeSpecs()
	maps.Copy(specs, a.Specs)
	a.Specs = specs
	return a, nil
}

// calls is a Set with the accounts it asks.
type calls struct {
	set      *Set
	accounts *account.Service
}

// rows are the sections of the page.
func (c calls) rows() ([]settingsapi.Row, error) {
	if !c.set.breach.Load() { // an owner who switches it on would leave rules nobody can sign in under
		return nil, errors.New("signin: account.Config.Breach needs Set.Breach")
	}
	rows := []settingsapi.Row{
		&settingsapi.Section[Address, settingsapi.NoSecrets]{
			Section: c.set.address, Title: "Address", Rule: c.address,
			Codes: []errcode.Code{CodeAddressElsewhere, CodeAddressHidden, CodeAddressByName, CodeAddressDropped, CodeAddressShuts, CodeProviderNoAddress},
			Warns: []errcode.Code{CodePasskeysStop, CodePeopleLockedOut, CodeMailNoAddress, CodeProviderReturn}, Owners: []*httpwire.Owner{owner.Owner},
		},
		&settingsapi.Section[Factors, settingsapi.NoSecrets]{
			Section: c.set.factors, Title: "How people sign in", Rule: c.factors,
			Codes: []errcode.Code{CodeOwnerNeedsFactor, CodeYoursFirst}, Warns: []errcode.Code{CodeSignInAgain, CodeNoOtherWayIn}, Owners: []*httpwire.Owner{owner.Owner},
		},
		&settingsapi.Section[Stay, settingsapi.NoSecrets]{Section: c.set.stay, Title: "How long somebody stays signed in"},
	}
	if c.set.mail != nil {
		if !c.set.mail.given.Load() { // an owner who switches mail on would shut everybody out
			return nil, errors.New("signin: account.Config.Mailer needs Set.Mailer")
		}
		rows = append(rows, &settingsapi.Section[Mail, MailSecrets]{
			Section: c.set.mail.section, Title: "Mail", Rule: c.mailRule, Codes: []errcode.Code{CodeMailInClear, CodeMailNoPassword}, Warns: []errcode.Code{CodeMailNoAddress},
		})
	}
	if c.set.login != nil {
		if c.set.cfg.OnePerson != c.accounts.OnePerson() {
			return nil, errors.New("signin: Config.OnePerson says otherwise than the app's account.Policy")
		}
		rows = append(rows, c.providerRow())
	}
	return rows, nil
}

// who is the name in the history of the settings. A key stands there beside its person, who
// may have several.
func who(ctx context.Context) string {
	p, _ := accesswire.Principal(ctx)
	switch {
	case p.User == nil:
		return ""
	case p.IsAPIKey():
		return p.User.Username + " (API key " + p.KeyLabel + ")"
	}
	return p.User.Username
}

// noted writes into the security log, in the step of the save, who changed which fields, a
// row of the app's own among them.
func (c calls) noted(ctx context.Context, tx *sqlitestore.Tx, section string, changed []string) error {
	return c.log(ctx, tx, section+"_changed", fieldNames(changed))
}

// fieldNames is changed as one line of the security log, which takes 256 printable bytes. A
// section of the app's own can have any number of fields, and a map in it any key.
func fieldNames(changed []string) string {
	line := strings.Join(changed, ", ")
	if len(line) > 256 || strings.ContainsFunc(line, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return fmt.Sprintf("fields: %d", len(changed))
	}
	return line
}

func (c calls) log(ctx context.Context, tx *sqlitestore.Tx, what, detail string) error {
	p, _ := accesswire.Principal(ctx)
	return appendLog(ctx, tx, c.accounts, account.As(p), what, detail)
}

func appendLog(ctx context.Context, tx *sqlitestore.Tx, accounts *account.Service, who account.Actor, what, detail string) error {
	_, err := accounts.AppendLog(ctx, accessdb.In(tx), account.AppEntry{Kind: name + "." + what, Detail: detail, Actor: who})
	return err
}

// owner asks again, inside the save and before it changes anything, who saves.
func (c calls) owner(ctx context.Context, tx *sqlitestore.Tx) error {
	if err := c.set.catchUp(ctx, tx); err != nil {
		return err
	}
	p, _ := accesswire.Principal(ctx)
	return c.accounts.RequireRightIn(ctx, accessdb.In(tx), p, access.RightSignIn)
}

// address judges a save of the address by the request that brings it, and by
// what it takes from people.
func (c calls) address(ctx context.Context, q sqlitestore.Queryer, f *settingsapi.Findings, was *Address, now Address) error {
	old := defaultAddress()
	if was != nil {
		old = was.usable()
		if now.Address == was.Address {
			now.Address = old.Address // left as it is, so it counts as it did
		}
	}
	now.Aliases = now.usable().Aliases // the section's own check refuses a new one that is none
	c.opened(ctx, f, old, now)
	if err := c.mailWithout(ctx, q, f, now.Address); err != nil {
		return err
	}
	if now.Address == old.Address {
		return nil // nobody's way in changes with a further name
	}
	if now.Address != "" && !now.Address.isAddress() {
		return nil // the section's own check refuses it at its field
	}
	return c.addressTakes(ctx, q, f, now)
}

// addressTakes says who loses a way in with another address.
func (c calls) addressTakes(ctx context.Context, q sqlitestore.Queryer, f *settingsapi.Findings, now Address) error {
	tx, ok := q.(*sqlitestore.Tx)
	if !ok {
		return errStore
	}
	factors, err := c.set.factorsIn(ctx, tx)
	if err != nil {
		return err
	}
	provider, err := c.set.providerIn(ctx, tx)
	if err != nil {
		return err
	}
	if provider.Enabled && now.Address == "" {
		f.Refuse("address", CodeProviderNoAddress, "address")
		return nil
	}
	if provider.Enabled {
		f.Warn(CodeProviderReturn)
	}
	rules, err := c.set.rulesOf(now, factors.Value, c.counting(provider))
	if err != nil {
		return err
	}
	in := accessdb.In(tx)
	if refused := c.accounts.CheckRules(ctx, in, rules); refused != nil {
		return refused
	}
	takes, err := c.accounts.RulesImpact(ctx, in, rules)
	if err != nil {
		return err
	}
	f.WarnCount(CodePasskeysStop, takes.Passkeys)
	f.WarnCount(CodePeopleLockedOut, takes.LockedOut)
	return nil
}

// factors judges a save of what people need to sign in by who could sign in
// after it.
func (c calls) factors(ctx context.Context, q sqlitestore.Queryer, f *settingsapi.Findings, was *Factors, now Factors) error {
	old := defaultFactors()
	if was != nil {
		old = *was
	}
	if now == old {
		return nil
	}
	tx, ok := q.(*sqlitestore.Tx)
	if !ok {
		return errStore
	}
	address, err := c.set.Address(ctx, tx)
	if err != nil {
		return err
	}
	provider, err := c.set.providerIn(ctx, tx)
	if err != nil {
		return err
	}
	rules, err := c.set.rulesOf(address, now, c.counting(provider))
	if err != nil {
		return err
	}
	in := accessdb.In(tx)
	if now.SecondFactor && !old.SecondFactor {
		ok, err = c.turnsOn(ctx, in, f, rules)
	} else {
		err = c.accounts.CheckRules(ctx, in, rules)
	}
	if err != nil || !ok {
		return err
	}
	takes, err := c.accounts.RulesImpact(ctx, in, rules)
	if err != nil {
		return err
	}
	f.WarnCount(CodeNoOtherWayIn, takes.LockedOut)
	return nil
}

// turnsOn judges a second factor for everybody: whoever saves it has one, and
// every owner could still sign in. It is false once it has refused.
func (c calls) turnsOn(ctx context.Context, in account.Tx, f *settingsapi.Findings, rules account.Rules) (bool, error) {
	p, _ := accesswire.Principal(ctx)
	err := c.accounts.CheckSecondFactorReady(ctx, in, p)
	if errors.Is(err, account.ErrEnableWithoutSecondFactor) {
		f.Refuse("second_factor", CodeYoursFirst, "second_factor")
		return false, nil
	}
	if err != nil {
		return false, err
	}
	err = c.accounts.CheckRules(ctx, in, rules)
	if e, is := errors.AsType[*account.RulesError](err); is && e.Field == "RequireSecondFactor" {
		f.Refuse("second_factor", CodeOwnerNeedsFactor, "second_factor")
		return false, nil
	}
	f.Warn(CodeSignInAgain)
	return err == nil, err
}

// opened judges now by the name its page was opened by. A program has no page: what it
// enters is its person's to know, as with the command on the server, but it too keeps the
// name that it calls by and the one from before.
func (calls) opened(ctx context.Context, f *settingsapi.Findings, old, now Address) {
	r, ok := caller.Of(ctx)
	if !ok {
		f.Refuse("address", CodeAddressElsewhere)
		return
	}
	// Two names for one page where a proxy hides the one in the browser: the app
	// has to go on answering to both.
	at, _ := urlform.ParseOrigin("https://" + r.Host)
	sent := r.Header.Get("Origin")
	p, _ := accesswire.Principal(ctx)
	if now.Address != old.Address {
		switch {
		case p.IsAPIKey():
		case now.Address == "" && !(Address{}).admits(r):
			f.Refuse("address", CodeAddressByName, "address")
		case now.Address != "" && sent != string(now.Address):
			f.Refuse("address", CodeAddressElsewhere, "address")
		case now.Address != "" && at.String() != string(now.Address):
			f.Refuse("address", CodeAddressHidden, "address")
		}
		if old.Address != "" && !slices.Contains(now.Aliases, old.Address) {
			f.Refuse("aliases", CodeAddressDropped, "address", "aliases")
		}
	}
	if !now.admits(r) {
		f.Refuse("aliases", CodeAddressShuts, "address", "aliases")
	}
}

// refusals is the errors of [calls.owner] with their codes.
type refusals struct{ *httpwire.Owner }

func (o refusals) codes() []errcode.Code {
	out := make([]errcode.Code, 0, len(o.Codes))
	for _, c := range o.Codes {
		out = append(out, c.Code)
	}
	return out
}

var owner = refusals{&httpwire.Owner{
	Name:      "access",
	Sentinels: map[string]error{"ErrRecentAuthRequired": access.ErrRecentAuthRequired},
	Types:     map[string]reflect.Type{"RightError": reflect.TypeFor[*account.RightError]()},
	Codes: []httpwire.OwnerCode{
		{Err: access.ErrRecentAuthRequired, Code: access.CodeRecentAuthRequired, Answer: answer},
		{Type: reflect.TypeFor[*account.RightError](), Code: access.CodeRightRequired, Answer: answer},
	},
}}

// answer is access's own answer to err.
func answer(err error, _ time.Time) *httpwire.Error {
	e, ok := access.ErrorFor(err)
	if re, is := errors.AsType[*account.RightError](err); is {
		e, ok = access.RightRequired(re.Right, err), true
	}
	if !ok {
		return nil
	}
	return &httpwire.Error{Code: e.Code, Message: e.Detail, Reason: e.Reason, RetryAfter: e.RetryAfter}
}
