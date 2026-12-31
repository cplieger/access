package accessadmin

import (
	"errors"
	"slices"
	"strings"
)

// Verb is one command, for an app's own help.
type Verb struct {
	Name string // what follows "<program> admin"
	Args string // its arguments, as a help line shows them
	Help string // what it does, in one sentence
}

const (
	setupToken        = "setup-token"
	temporaryPassword = "temporary-password"
	resetSecondFactor = "reset-second-factor"
	relinkOIDC        = "relink-oidc"
	createKey         = "create-key"
	setAddress        = "set-address"
	newKey            = "new-key"

	noAddress = "none" // set-address without a name
)

const issueArgs = "<user> [--keep-keys] [--reset-second-factor]"

var verbs = []Verb{
	{setupToken, "", "Prints the code for the first start. Every earlier code ends."},
	{temporaryPassword, issueArgs, "Prints a password that works once within a day, for somebody who cannot sign in. Their API keys end without --keep-keys."},
	{resetSecondFactor, "<user>", "Deletes the authenticator app and the recovery code of somebody who lost them."},
	{relinkOIDC, issueArgs, "Removes a lost link to the login service and prints a temporary password. The API keys end without --keep-keys."},
	{createKey, "[<user>] --label <text> --right <name>...", "Prints a new API key of an owner. Name the owner if there are several."},
	{setAddress, "<https://name>|none", "Sets the address people open the app by, for when nobody can open it to change that there."},
	{newKey, "", "Makes a new key file where the old one is lost for good. The saved secrets have to be entered again."},
}

// Verbs are the commands, in the order of a help text.
func Verbs() []Verb { return slices.Clone(verbs) }

// Has reports whether verb is one of them.
func Has(verb string) bool { return listed(verb) != "" }

// listed is verb as the list of commands has it, empty for none, so that the log
// names a command in our words and never in those of a request.
func listed(verb string) string {
	for i := range verbs {
		if verbs[i].Name == verb {
			return verbs[i].Name
		}
	}
	return ""
}

// request is one command as it travels.
type request struct {
	Verb              string   `json:"verb"`
	User              string   `json:"user,omitempty"`
	Address           string   `json:"address,omitempty"`
	Label             string   `json:"label,omitempty"`
	Rights            []string `json:"rights,omitempty"`
	KeepKeys          bool     `json:"keep_keys,omitempty"`
	ResetSecondFactor bool     `json:"reset_second_factor,omitempty"`
}

// answer is what a command says, and the one secret it may have made. A
// refused one has a code.
type answer struct {
	Say    string `json:"say"`
	Secret string `json:"secret,omitempty"`
	Code   string `json:"code,omitempty"`
}

// parse reads the arguments of a command, whose flags may stand anywhere.
func parse(args []string) (request, error) {
	if len(args) == 0 || !Has(args[0]) {
		return request{}, errors.New("name one of these commands")
	}
	req := request{Verb: args[0]}
	for rest := args[1:]; len(rest) > 0; {
		if rest[0] == "--" { // what follows is a user, whatever it begins with
			if len(rest) != 2 || req.User != "" {
				return request{}, errors.New("name one user after --")
			}
			req.User = rest[1]
			break
		}
		n, err := req.take(rest)
		if err != nil {
			return request{}, err
		}
		rest = rest[n:]
	}
	err := req.check()
	return req, err
}

// check refuses a command that lacks its user or names one it has no use for.
func (q *request) check() error {
	switch {
	case !Has(q.Verb):
		return errors.New("name one of these commands")
	case (q.Verb == setupToken || q.Verb == setAddress || q.Verb == newKey) && q.User != "" || q.Verb != setAddress && q.Address != "":
		return errors.New("too many arguments")
	case q.Verb == setAddress && q.Address == "":
		return errors.New("name the address, https://notes.example.org, or " + noAddress)
	case q.User == "" && q.Verb != setupToken && q.Verb != createKey && q.Verb != setAddress && q.Verb != newKey:
		return errors.New("name the user")
	}
	return nil
}

// take reads the first argument of rest, with its value, and returns how many
// it took.
func (q *request) take(rest []string) (int, error) {
	arg, issues := rest[0], q.Verb == temporaryPassword || q.Verb == relinkOIDC
	flag, _, _ := strings.Cut(arg, "=") // a value may be a secret typed into the wrong place
	switch {
	case !strings.HasPrefix(arg, "-") && q.Verb == setAddress:
		if q.Address != "" {
			return 0, errors.New("too many arguments")
		}
		q.Address = arg
	case !strings.HasPrefix(arg, "-"):
		if q.User != "" {
			return 0, errors.New("too many arguments")
		}
		q.User = arg
	case issues && arg == "--keep-keys":
		q.KeepKeys = true
	case issues && arg == "--reset-second-factor":
		q.ResetSecondFactor = true
	case q.Verb == createKey:
		return q.takeOfKey(rest)
	default:
		return 0, errors.New(q.Verb + " has no " + flag)
	}
	return 1, nil
}

// takeOfKey is take for the flags of create-key, whose value may stand behind
// a "=" or in the next argument.
func (q *request) takeOfKey(rest []string) (int, error) {
	flag, value, joined := strings.Cut(rest[0], "=")
	n := 1
	if !joined && len(rest) > 1 {
		value, n = rest[1], 2
	}
	switch {
	case flag != "--label" && flag != "--right":
		return 0, errors.New(createKey + " has no " + flag)
	case !joined && n == 1:
		return 0, errors.New(flag + " needs a value")
	case flag == "--label":
		q.Label = value
	default:
		q.Rights = append(q.Rights, value)
	}
	return n, nil
}
