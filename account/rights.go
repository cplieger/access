package account

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/cplieger/access"
)

// Right is one line of the app's list of what a person or an API key may do
// ([Config].Rights), as a form shows it. An app names its rights after what
// is done in it, a group of things each: what can be undone apart from what
// is gone for good.
type Right struct {
	// Name is stored with every user and key that has the right, so it never
	// changes: a lowercase letter, then at most 31 lowercase letters, digits
	// and underscores. An access.Right constant means what its comment says.
	Name string `json:"name"`
	// Label is the right's name for people, such as "Delete subtitles". Leave
	// it empty for an access.Right constant, whose label is the same in every
	// app.
	Label string `json:"label"`
	// Allows is one sentence on what the right lets a person do in this app.
	// Empty is access's own sentence, for an access.Right constant.
	Allows string `json:"allows"`
	// Warning marks a right a form warns about: whoever has it can in effect
	// do everything the app can. It is always set on access.RightCommands.
	Warning bool `json:"warning,omitempty"`
	// KeysOnly marks a right that is ticked on an API key and never on a person:
	// access.RightSignIn and access.RightBackups. New sets it.
	KeysOnly bool `json:"keys_only,omitempty"`
}

// commonRights are the rights that mean the same in every app.
var commonRights = []Right{
	{Name: access.RightView, Label: "View", Allows: "See everything in the app, never a stored password or key."},
	{Name: access.RightSettings, Label: "Settings", Allows: "Change how the app behaves, and start a backup."},
	{Name: access.RightConnections, Label: "Connections", Allows: "Change the addresses and keys of other services."},
	{Name: access.RightCommands, Label: "Run commands", Allows: "Have programs run on the machine, and read what they print.", Warning: true},
	{Name: access.RightUsers, Label: "Manage users", Allows: "Invite, change and remove people who do not have this permission themselves."},
	{Name: access.RightAPIKeys, Label: "Make API keys", Allows: "Create API keys with at most the same permissions."},
	{Name: access.RightSignIn, Label: "Set up the sign-in", Allows: "Change the login service, the mail server, the app's address, the trusted proxies and the second factor, and send a stored password to a new address. Whoever has this key can let themselves in for good.", Warning: true, KeysOnly: true},
	{Name: access.RightBackups, Label: "Manage backups", Allows: "Bring a backup back, delete backups, and keep fewer or none.", KeysOnly: true},
}

// keysAlone is what access.RightAPIKeys allows in an app of one person, where
// nobody has access.RightUsers (AdmitsSecurityLog).
const keysAlone = "Create API keys with at most the same permissions, and read the security log."

const maxRightName = 32

func validRightName(name string) bool {
	if name == "" || len(name) > maxRightName || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for i := range len(name) {
		if c := name[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// fillCommon gives r, which the app lists, what common says of it. The tick for API
// keys names the security log in an app of one person, also behind a sentence of the
// app's own.
func fillCommon(r *Right, common Right, onePerson bool) {
	if onePerson && r.Name == access.RightAPIKeys {
		common.Allows = keysAlone
		if r.Allows != "" {
			r.Allows += " Read the security log."
		}
	}
	r.Label, r.Allows, r.Warning, r.KeysOnly = common.Label, cmp.Or(r.Allows, common.Allows), r.Warning || common.Warning, common.KeysOnly
}

// completeRights is New's check of Config.Rights, each common one filled in:
// a name outside the grammar or listed twice, a common right with a label of
// its own, and an app's own right without a label or a sentence, or with a
// label the list has already, are refused.
func completeRights(list []Right, onePerson bool) ([]Right, error) {
	out := slices.Clone(list)
	for i := range out {
		r := &out[i]
		refuse := func(why string) error { return fmt.Errorf("account: Config.Rights %q %s", r.Name, why) }
		c := slices.IndexFunc(commonRights, func(c Right) bool { return c.Name == r.Name })
		switch {
		case !validRightName(r.Name):
			return nil, refuse("is not a lowercase letter and at most 31 lowercase letters, digits and underscores")
		case r.Name == access.RightOwner:
			return nil, refuse("is what only an owner has, and nobody is given it; ask for it in a row and leave it out of the list")
		case c >= 0 && r.Label != "":
			return nil, refuse("has a label of its own; it means the same in every app, so leave Label empty")
		case c >= 0:
			fillCommon(r, commonRights[c], onePerson)
		case r.Label == "" || r.Allows == "":
			return nil, refuse("needs a Label and an Allows sentence")
		case r.KeysOnly:
			return nil, refuse("sets KeysOnly, which New decides")
		case slices.ContainsFunc(commonRights, func(c Right) bool { return c.Label == r.Label }):
			return nil, refuse("has the label of a right that means the same in every app")
		}
		if slices.ContainsFunc(out[:i], func(o Right) bool { return o.Name == r.Name || o.Label == r.Label }) {
			return nil, refuse("is listed twice, by its name or its label")
		}
	}
	return out, nil
}

// OnePerson reports whether the app's Policy admits one account. Such an app has no
// route about other people, and access.RightAPIKeys reads its security log.
func (s *Service) OnePerson() bool { return s.singleUser }

// Rights returns Config.Rights with every label and sentence, in its order.
func (s *Service) Rights() []Right { return slices.Clone(s.rights) }

func (s *Service) hasRight(name string) bool {
	return slices.ContainsFunc(s.rights, func(r Right) bool { return r.Name == name })
}

// forPeople reports whether the app's list has name for a person.
func (s *Service) forPeople(name string) bool {
	return slices.ContainsFunc(s.rights, func(r Right) bool { return r.Name == name && !r.KeysOnly })
}

// everyRight is the names of the app's rights, and peoplesRights of those a
// person has.
func (s *Service) everyRight() []string {
	names := make([]string, len(s.rights))
	for i := range s.rights {
		names[i] = s.rights[i].Name
	}
	return names
}

func (s *Service) peoplesRights() []string {
	return slices.DeleteFunc(s.everyRight(), func(n string) bool { return !s.forPeople(n) })
}

// pickPeoplesRights is pickRights for a person, to whom a right for API keys alone
// is ErrUnknownRight.
func (s *Service) pickPeoplesRights(names []string) ([]string, error) {
	if slices.ContainsFunc(names, func(n string) bool { return !s.forPeople(n) }) {
		return nil, ErrUnknownRight
	}
	return s.pickRights(names)
}

// pickRights is the names someone chose as they are stored: in the order of
// the app's list, none twice. A name outside the list is ErrUnknownRight, and
// no name at all ErrNoRights, unless the app tells no people apart.
func (s *Service) pickRights(names []string) ([]string, error) {
	for _, n := range names {
		if !s.hasRight(n) {
			return nil, ErrUnknownRight
		}
	}
	if len(names) == 0 && len(s.peoplesRights()) != 0 {
		return nil, ErrNoRights
	}
	return s.orderRights(names), nil
}

// orderRights is names in the order of the app's list, each once, without one
// the list no longer has; nil for none.
func (s *Service) orderRights(names []string) []string {
	var out []string
	for i := range s.rights {
		if n := s.rights[i].Name; slices.Contains(names, n) {
			out = append(out, n)
		}
	}
	return out
}

// orderPeoplesRights is orderRights for a person.
func (s *Service) orderPeoplesRights(names []string) []string {
	return slices.DeleteFunc(s.orderRights(names), func(n string) bool { return !s.forPeople(n) })
}

// checkRuleRights is the check of the rights a Rules value gives, whatever the
// app's list holds: whoever joins by a sign-up or a login service gets some,
// and a sign-up never gives access.RightUsers or access.RightAPIKeys.
func (s *Service) checkRuleRights(r *Rules) error {
	switch {
	case len(s.peoplesRights()) == 0:
		return nil
	case r.Registration != RegistrationOff && len(r.RegistrationRights) == 0:
		return &RulesError{Field: fieldRegistrationRights, Reason: "empty while sign-ups are on"}
	case slices.Contains(r.RegistrationRights, access.RightUsers), slices.Contains(r.RegistrationRights, access.RightAPIKeys):
		return &RulesError{Field: fieldRegistrationRights, Reason: "a sign-up cannot give users or api_keys"}
	case r.Provisioning.Enabled && len(r.Provisioning.Rights) == 0:
		return &RulesError{Field: fieldProvisioning, Reason: "Rights is empty while Enabled"}
	}
	return nil
}

// checkRuleNames refuses a right in r that the app's list lacks, for a save.
// Stored rules may name one that an update of the app took away: it counts for
// nothing (orderRights).
func (s *Service) checkRuleNames(r *Rules) error {
	for _, f := range []struct {
		field string
		names []string
	}{
		{fieldRegistrationRights, r.RegistrationRights},
		{fieldProvisioning, r.Provisioning.named()},
	} {
		for _, n := range f.names {
			if !s.forPeople(n) {
				return &RulesError{Field: f.field, Reason: "names a right the app does not have for people"}
			}
		}
	}
	return nil
}

// noneLeft reports whether nothing of given, the rights the rules give somebody
// who joins, is in the app's list, so that nobody gets an account that may do
// nothing. An app without rights for people gives none, and that is no lack.
func (s *Service) noneLeft(given []string) bool {
	return len(s.orderPeoplesRights(given)) == 0 && len(s.peoplesRights())+len(given) != 0
}

// counted is u with the rights of the app's list alone, as an actor's user is
// read inside an Update; the Authenticator cuts a request's the same way.
func (s *Service) counted(u *access.User) *access.User {
	c := u.Clone()
	c.Rights = s.orderRights(u.Rights)
	return c
}

// CountingRights is the rights of k that count while its user is u: those of
// the app's list that u has as well.
func (s *Service) CountingRights(k *access.Key, u *access.User) []string {
	return slices.DeleteFunc(s.orderRights(k.Rights), func(right string) bool { return !s.counted(u).May(right) })
}

// manages reports whether u manages the others: an owner or a holder of
// access.RightUsers, whom only an owner changes.
func manages(u *access.User) bool { return u.May(access.RightUsers) }

// manages is the function for what u can do now: a stored access.RightUsers the
// app no longer lists counts for nothing, and protects its user all the same.
func (s *Service) manages(u *access.User) bool { return manages(s.counted(u)) }

// may reports whether a, an operation's actor as its Update read it, has
// right: its user, and its key when it is one.
func (a Actor) may(right string) bool {
	u, ok := a.user()
	return ok && u.Enabled && u.May(right) && (!a.isKey() || slices.Contains(a.principal.Rights, right))
}

func (a Actor) isKey() bool { return a.kind == actorPrincipal && a.principal.KeyID != 0 }

// givesGuard is the rule on the rights d gives, for every Policy: a principal
// gives only what it has itself, beyond what the target has already, and
// access.RightUsers only as an owner. An out-of-band actor gives any, and so
// does a creation the rules decide, which has no actor.
func givesGuard(d *Decision) error {
	if _, ok := d.Actor.Principal(); !ok {
		return nil
	}
	var has []string
	if d.Target != nil {
		has = d.Target.Rights
	}
	actor := storedActor(d.Actor, d.Users)
	for _, right := range d.Rights {
		switch {
		case slices.Contains(has, right):
		case !actor.may(right):
			return &PolicyError{Op: d.Op, Reason: ReasonRightNotHeld, Right: right}
		case right == access.RightUsers && !actsAsOwner(d):
			return &PolicyError{Op: d.Op, Reason: ReasonNotOwner}
		}
	}
	return nil
}

// ErrRightRequired is matched by every *RightError.
var ErrRightRequired = errors.New("account: a right is missing")

// RightError is a principal without Right, which the operation needs. An API
// key needs it on itself and on its user. It matches ErrRightRequired.
type RightError struct {
	Right string
}

func (e *RightError) Error() string { return "account: the right " + e.Right + " is missing" }

// Is reports ErrRightRequired.
func (*RightError) Is(target error) bool { return target == ErrRightRequired }
