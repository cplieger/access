package door

import (
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// getsIn says how p could sign in now: here with what is their own, and
// through the login service. A passkey of an older address of the app opens
// nothing, but is still asked for beside a password; so is an authenticator
// app whose secret cannot be read.
func (d *Door) getsIn(tx *bolttable.ReadTx, id int64, p *person) (here, service bool, err error) {
	service = p.Service != (identity{}) && d.rules.Load().service != nil
	theirs, err := passkeysOf(tx, id)
	if err != nil {
		return false, service, err
	}
	for _, k := range theirs {
		if d.passkeys != nil && k.RPID == d.passkeys.ID {
			return true, service, nil
		}
	}
	if p.Password == "" {
		return false, service, nil
	}
	if p.Authenticator != "" {
		_, err := d.sealer.Open(secretPurpose(id), p.Authenticator)
		return err == nil, service, nil
	}
	return len(theirs) == 0, service, nil // with nothing to ask for, a sign-in lets them add it
}

// staysIn refuses a change of one's own sign-in that has just been made, as
// long as it is not saved, when it leaves no way in, or takes the second
// factor from somebody who must have one.
func (d *Door) staysIn(c *change, p *person) error {
	r := d.rules.Load()
	here, service, err := d.getsIn(c.tx.Read(), c.id, p)
	if err != nil {
		return err
	}
	if r.onlyService() && !p.Grant.Admin {
		here = false
	}
	if !here && !service {
		return api.Refuse(LastWayIn, "")
	}
	theirs, err := under(c.tx.Read(), passkeysByPerson, number(c.id))
	if err == nil && r.SecondFactor && p.Password != "" && p.Authenticator == "" && len(theirs) == 0 {
		err = api.Refuse(LastSecondFactor, "")
	}
	return err
}
