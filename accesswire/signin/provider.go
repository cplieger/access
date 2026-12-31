package signin

import (
	"crypto/x509"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/sqlitestore/settings"
)

// Provider is the section "provider": the login service people sign in through, such
// as Authentik, which speaks OpenID Connect. An app for one person has [OwnProvider].
type Provider struct {
	// Issuer is the address the login service has for this app, to the letter as its
	// discovery document says it.
	Issuer   ProviderAddress `json:"issuer"`
	ClientID ClientID        `json:"client_id"`
	// Name stands on the button, "Continue with Authentik".
	Name ProviderName `json:"name"`
	// Certificate is the certificate of an authority of one's own, as PEM, that has
	// signed the login service's. Empty for one that every browser trusts.
	Certificate PEM `json:"certificate"`
	// GroupsClaim is where the login service names a person's groups.
	GroupsClaim ClaimName `json:"groups_claim"`
	// Admit are the groups that get in. Empty is everybody the login service lets
	// through to this app.
	Admit Groups `json:"admit"`
	// Rights are what everybody from the login service may do, and GroupRights what
	// the people of a group may do beside it.
	Rights      RightNames  `json:"rights"`
	GroupRights GroupRights `json:"group_rights"`
	Enabled     bool        `json:"enabled"`
	// NewAccounts makes an account for whoever gets in and has none.
	NewAccounts bool `json:"new_accounts"`
	// SyncRights gives the rights anew at each sign-in, from the groups of then.
	SyncRights bool `json:"sync_rights"`
	// CheckHourly asks the login service about once an hour whether somebody is still
	// there.
	CheckHourly bool `json:"check_hourly"`
}

// OwnProvider is the section "provider" of an app for one person: its owner links
// their account to the login service once, and nobody else comes in through it.
type OwnProvider struct {
	Issuer      ProviderAddress `json:"issuer"`
	ClientID    ClientID        `json:"client_id"`
	Name        ProviderName    `json:"name"`
	Certificate PEM             `json:"certificate"`
	Enabled     bool            `json:"enabled"`
	CheckHourly bool            `json:"check_hourly"`
}

func (v OwnProvider) whole() Provider {
	return Provider{Issuer: v.Issuer, ClientID: v.ClientID, Name: v.Name, Certificate: v.Certificate, Enabled: v.Enabled, CheckHourly: v.CheckHourly}
}

// ProviderSecrets are the secrets of the section "provider".
type ProviderSecrets struct {
	// ClientSecret is what the login service gave for the client ID. Some give none.
	ClientSecret httpwire.Secret `json:"client_secret"`
}

// ProviderAddress is an address of a login service.
type ProviderAddress string

// Bytes leaves room for a path that names a tenant and an app.
func (ProviderAddress) Bytes() (lo, hi int) { return 0, 1024 }

// ClientID is an app's name at a login service.
type ClientID string

// Bytes is far more than any service gives.
func (ClientID) Bytes() (lo, hi int) { return 0, 256 }

// ProviderName is a login service's name for people.
type ProviderName string

// Bytes is 64 characters of any script.
func (ProviderName) Bytes() (lo, hi int) { return 0, 256 }

// ClaimName is a member of what a login service says of a person.
type ClaimName string

// Bytes leaves room for a name that is an address, as some services have it.
func (ClaimName) Bytes() (lo, hi int) { return 0, 256 }

// GroupName is a group at a login service.
type GroupName string

// Bytes leaves room for a path of groups.
func (GroupName) Bytes() (lo, hi int) { return 1, 256 }

// Groups is a list of them.
type Groups []GroupName

// maxGroups is how many groups a list has.
const maxGroups = 64

// Count is how many there may be.
func (Groups) Count() (lo, hi int) { return 0, maxGroups }

// RightName is the name of a right of the app.
type RightName string

// Bytes is an account.Right's Name.
func (RightName) Bytes() (lo, hi int) { return 1, 32 }

// RightNames is a set of them.
type RightNames []RightName

// Count is more than any app has rights.
func (RightNames) Count() (lo, hi int) { return 0, 64 }

// GroupRight is what the people of a group may do.
type GroupRight struct {
	Group  GroupName  `json:"group"`
	Rights RightNames `json:"rights"`
}

// GroupRights is a list of them, each group once.
type GroupRights []GroupRight

// Count is how many there may be.
func (GroupRights) Count() (lo, hi int) { return 0, maxGroups }

const (
	secretClient    = "client_secret"
	sectionProvider = "provider"
)

func defaultProvider() Provider {
	return Provider{GroupsClaim: "groups", Admit: Groups{}, Rights: RightNames{}, GroupRights: GroupRights{}, CheckHourly: true}
}

func defaultOwnProvider() OwnProvider { return OwnProvider{CheckHourly: true} }

// checkProvider is the section's own check. What is empty is refused only while the
// login service is on.
func checkProvider(f settings.Findings, v *Provider) {
	need := func(field, text string, ok bool) {
		switch {
		case text != "" && !ok:
			f.Refuse(field, errcode.FieldPattern, field)
		case text == "" && v.Enabled:
			f.Refuse(field, errcode.FieldRequired, field, "enabled")
		}
	}
	try := func(change func(*oidc.Config)) bool {
		c := oidc.Config{IssuerURL: "https://login.example", ClientID: "c", Name: "n", RedirectURL: "https://app.example/callback"}
		change(&c)
		return c.Validate() == nil
	}
	need("issuer", string(v.Issuer), try(func(c *oidc.Config) { c.IssuerURL = string(v.Issuer) }))
	need("client_id", string(v.ClientID), try(func(c *oidc.Config) { c.ClientID = string(v.ClientID) }))
	need("name", string(v.Name), try(func(c *oidc.Config) { c.Name = string(v.Name) }))
	if v.Certificate != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(v.Certificate)) {
		f.Refuse("certificate", errcode.FieldPattern, "certificate")
	}
	if v.GroupsClaim == "" && (len(v.Admit) > 0 || len(v.GroupRights) > 0 || v.SyncRights) {
		f.Refuse("groups_claim", errcode.FieldRequired, "groups_claim", "admit", "group_rights", "sync_rights")
	}
	twice(f, "admit", v.Admit)
	twice(f, "rights", v.Rights)
	for i, g := range v.GroupRights {
		at := entry("group_rights", i)
		if slices.ContainsFunc(v.GroupRights[:i], func(o GroupRight) bool { return o.Group == g.Group }) {
			f.Refuse(at+".group", errcode.FieldDuplicate, "group_rights")
		}
		twice(f, at+".rights", g.Rights)
	}
	if v.SyncRights && slices.Contains(v.Rights, access.RightUsers) {
		f.Refuse("rights", CodeProviderUsersForAll, "rights", "sync_rights")
	}
}

func twice[T comparable](f settings.Findings, list string, all []T) {
	for i, x := range all {
		if slices.Contains(all[:i], x) {
			f.Refuse(entry(list, i), errcode.FieldDuplicate, list)
		}
	}
}

// rulesFor puts what follows from v into r, with a login service that has not been
// reached yet.
func (v *Provider) rulesFor(r *account.Rules) {
	if !v.Enabled {
		return
	}
	r.OIDC = oidc.Unreached(&oidc.Config{IssuerURL: string(v.Issuer), Name: string(v.Name)})
	if len(v.Admit) > 0 {
		r.OIDCAdmission = account.OIDCAdmission{Claim: string(v.GroupsClaim), AllowedValues: texts(v.Admit)}
	}
	r.Provisioning = account.Provisioning{Enabled: v.NewAccounts, SyncRights: v.SyncRights, Rights: texts(v.Rights)}
	if len(v.GroupRights) > 0 || v.SyncRights {
		r.Provisioning.RightsClaim = string(v.GroupsClaim)
	}
	if len(v.GroupRights) > 0 {
		r.Provisioning.RightsByValue = make(map[string][]string, len(v.GroupRights))
		for _, g := range v.GroupRights {
			r.Provisioning.RightsByValue[string(g.Group)] = texts(g.Rights)
		}
	}
}

func texts[T ~string](all []T) []string {
	out := make([]string, len(all))
	for i, x := range all {
		out[i] = string(x)
	}
	return out
}
