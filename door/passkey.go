package door

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/rights"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/api"
)

// PasskeyAsk is what the browser needs to use or make a passkey.
type PasskeyAsk struct {
	// Options is the JSON for the browser's parseRequestOptionsFromJSON or
	// parseCreationOptionsFromJSON.
	Options string    `json:"options"`
	Ticket  string    `json:"ticket"` // Send it back with the browser's answer.
	Ends    time.Time `json:"ends"`
}

// PasskeyAnswer is what the browser answered.
type PasskeyAnswer struct {
	Ticket string `json:"ticket" min:"1" max:"4096"`
	// Response is the JSON of the browser's credential.
	Response string `json:"response" min:"1" max:"65536"`
}

// Passkey is one passkey of the caller.
type Passkey struct {
	ID   int64      `json:"id"`
	Name string     `json:"name"` // Of the device or service that keeps it.
	Made time.Time  `json:"made"`
	Used *time.Time `json:"used"` // Null when it was never used.
}

type (
	passkeyNew struct{ Body PasskeyAnswer }
	passkeyRef struct {
		ID int64 `path:"id" min:"1"`
	}
)

// begun holds the passkeys being made. Each belongs to a person who proved
// themself; a restart forgets them.
type begun struct {
	mu   sync.Mutex
	open map[string]making
}

type making struct {
	ceremony wiring.Ceremony
	person   int64
	revision int // of the person: whatever changes about them ends it
	ends     time.Time
}

const maxBegun = 1000

func (b *begun) add(m making, now time.Time) (ticket string) {
	secret, _ := access.GenerateOpaqueToken()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open == nil {
		b.open = map[string]making{}
	}
	for t, o := range b.open {
		if !now.Before(o.ends) || len(b.open) >= maxBegun {
			delete(b.open, t)
		}
	}
	b.open[secret.Reveal()] = m
	return secret.Reveal()
}

func (b *begun) take(ticket string, person int64, revision int, now time.Time) (wiring.Ceremony, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	m, ok := b.open[ticket]
	if !ok || m.person != person {
		return wiring.Ceremony{}, false
	}
	delete(b.open, ticket)
	return m.ceremony, m.revision == revision && now.Before(m.ends)
}

// passkeysFor is how to handle passkeys for a site, off when it is empty.
func passkeysFor(site, title string) (*wiring.PasskeyOps, error) {
	if site == "" {
		return nil, nil
	}
	at, err := access.ParseOrigin(site)
	if err != nil {
		return nil, fmt.Errorf("door: Options.Site: %w", err)
	}
	host := at.Host()
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return nil, nil // passkeys need a name
	}
	rp, err := webauthn.New(webauthn.RPConfig{ID: host, DisplayName: title, Origins: []string{at.String()}})
	if err != nil {
		return nil, fmt.Errorf("door: Options.Site: %w", err)
	}
	ops, _ := wiring.ResolvePasskeys(webauthn.Method(func() *webauthn.RelyingParty { return rp }))
	return &ops, nil
}

// site is the page's address, when passkeys can work there.
func (d *Door) site(ctx context.Context) (access.Origin, bool) {
	r := api.Request(ctx)
	origin := r.Header.Get("Origin")
	if origin == "" && r.Header.Get("Sec-Fetch-Site") == "same-origin" {
		origin = "https://" + r.Host // browsers name no origin when a page only reads
	}
	o, err := access.ParseOrigin(origin)
	return o, err == nil && d.passkeys != nil && d.passkeys.CheckOrigin(o) == nil
}

// usablePasskeys counts those that work under the app's name of today.
func (d *Door) usablePasskeys(tx *bolttable.ReadTx, person int64) (n int, err error) {
	all, err := passkeysOf(tx, person)
	for _, k := range all {
		if d.passkeys != nil && k.RPID == d.passkeys.ID {
			n++
		}
	}
	return n, err
}

func (p *person) user(id int64) *access.User {
	return &access.User{ID: id, Username: p.Name, DisplayName: p.Shown, WebAuthnHandle: p.Handle}
}

func (k *passkey) credential(id int64) access.PasskeyCredential {
	up, uv, be, bs := access.DecodePasskeyFlags(k.Flags)
	return access.PasskeyCredential{
		ID: id, UserID: k.Person, Name: k.Name, CreatedAt: k.Made, LastUsedAt: k.Used, RPID: k.Site, Transport: k.Transport,
		CredentialID: k.Credential, PublicKey: k.Key, AAGUID: k.Model, SignCount: k.Count, RawFlags: k.Flags,
		UserPresent: up, UserVerified: uv, BackupEligible: be, BackupState: bs,
	}
}

func passkeysOf(tx *bolttable.ReadTx, person int64) (all []access.PasskeyCredential, err error) {
	ids, err := under(tx, passkeysByPerson, number(person))
	for _, id := range ids {
		k, found, err := passkeys.Get(tx, id)
		if err != nil {
			return nil, err
		}
		if found {
			all = append(all, k.credential(id))
		}
	}
	return all, err
}

// passkeyAsk begins a sign-in with a passkey. It says nothing about who has
// an account, and nothing is kept for it.
func (d *Door) passkeyAsk(ctx context.Context, _ none) (PasskeyAsk, error) {
	at, ok := d.site(ctx)
	if !ok {
		return PasskeyAsk{}, api.Refuse(NoPasskeys, "")
	}
	now := d.now()
	options, state, err := d.passkeys.BeginLogin(at, now)
	if err != nil {
		return PasskeyAsk{}, err
	}
	ends := now.Add(access.PasskeyCeremonyTimeout)
	ticket, err := sealUntil(d.passing, passkeyPurpose, state, ends)
	return PasskeyAsk{Options: string(options), Ticket: ticket, Ends: ends}, err
}

// prove checks a passkey inside the closing save and answers whose it is.
// An answer works once. Whether the person sleeps is the caller's to ask: a
// one-time code may be waking them.
func (d *Door) prove(ctx context.Context, c *change, in PasskeyAnswer) (int64, person, error) {
	no := func() (int64, person, error) { return 0, person{}, api.Refuse(WrongPasskey, "") }
	at, ok := d.site(ctx)
	if !ok {
		return 0, person{}, api.Refuse(NoPasskeys, "")
	}
	state, err := openUntil(d.passing, passkeyPurpose, in.Ticket, c.now)
	if err != nil {
		return no()
	}
	ceremony, err := d.passkeys.OpenLogin(state, at)
	if err != nil {
		return no()
	}
	mark := []byte(access.HexSHA256(string(state)))
	if err := spent.Insert(c.tx, mark, &ends{At: c.now.Add(access.PasskeyCeremonyTimeout)}); errors.Is(err, bolttable.ErrExists) {
		return no()
	} else if err != nil {
		return 0, person{}, err
	}
	var row passkey
	var id int64
	var p person
	got, err := d.passkeys.FinishAssertion(ctx, ceremony, strings.NewReader(in.Response), func(_ context.Context, handle, credential []byte) (*access.User, access.PasskeyCredential, bool, error) {
		var found bool
		var err error
		if id, row, found, err = find(c.tx.Read(), passkeysByCredential, credential); err != nil || !found {
			return nil, access.PasskeyCredential{}, false, err
		}
		if p, found, err = people.Get(c.tx.Read(), row.Person); err != nil || !found || !bytes.Equal(p.Handle, handle) {
			return nil, access.PasskeyCredential{}, false, err
		}
		return p.user(row.Person), row.credential(id), true, nil
	}, c.now)
	if errors.Is(err, access.ErrAuthBackend) {
		return 0, person{}, err
	}
	if err != nil || p.Off {
		return no()
	}
	row.Count, row.Flags, row.Used = got.Update.SignCount, got.Update.RawFlags, c.now
	if err := passkeys.Put(c.tx, id, &row); err != nil {
		return 0, person{}, err
	}
	if got.Update.CloneWarning {
		if err := c.note("passkey.count_went_back", entry{By: maker{Person: row.Person}, Person: row.Person, Name: row.Name}); err != nil {
			return 0, person{}, err
		}
	}
	return row.Person, p, nil
}

// passkeyBegin begins to make a passkey for a person who proved themself.
func (d *Door) passkeyBegin(ctx context.Context, tx *bolttable.ReadTx, id int64, p *person, now time.Time) (*PasskeyAsk, error) {
	at, ok := d.site(ctx)
	if !ok {
		return nil, nil
	}
	have, err := passkeysOf(tx, id)
	if err != nil {
		return nil, err
	}
	options, ceremony, err := d.passkeys.BeginRegistration(p.user(id), have, at, now)
	if err != nil {
		return nil, err
	}
	ends := now.Add(access.PasskeyCeremonyTimeout)
	return &PasskeyAsk{Options: string(options), Ticket: d.begun.add(making{ceremony, id, p.Revision, ends}, now), Ends: ends}, nil
}

// passkeyTake stores the passkey the browser made.
func (d *Door) passkeyTake(c *change, id int64, p *person, ticket, response string) (int64, *passkey, error) {
	ceremony, ok := d.begun.take(ticket, id, p.Revision, c.now)
	if !ok {
		return 0, nil, api.Refuse(EnrolmentOver, "")
	}
	made, err := d.passkeys.FinishRegistration(p.user(id), ceremony, strings.NewReader(response), c.now)
	if errors.Is(err, access.ErrAuthBackend) {
		return 0, nil, err
	}
	if err != nil {
		return 0, nil, api.Refuse(WrongPasskey, "")
	}
	have, err := passkeysOf(c.tx.Read(), id)
	if err != nil {
		return 0, nil, err
	}
	var names []string
	for _, k := range have {
		names = append(names, k.Name)
	}
	row := &passkey{
		Person: id, Credential: made.CredentialID, Key: made.PublicKey, Model: made.AAGUID, Count: made.SignCount, Flags: made.RawFlags,
		Site: made.RPID, Transport: made.Transport, Name: d.passkeys.Name(made.AAGUID, names), Made: c.now,
	}
	number := newID()
	if err := passkeys.Insert(c.tx, number, row); errors.Is(err, bolttable.ErrConflict) {
		return 0, nil, api.Refuse(WrongPasskey, "") // it is registered already
	} else if err != nil {
		return 0, nil, err
	}
	return number, row, c.note("passkey.added", entry{By: maker{Person: id}, Person: id, Name: p.Name})
}

func (c *change) dropPasskeys(person int64) error {
	ids, err := under(c.tx.Read(), passkeysByPerson, number(person))
	for _, id := range ids {
		if err == nil {
			_, err = passkeys.Delete(c.tx, id)
		}
	}
	return err
}

func shownPasskey(id int64, k *passkey) Passkey {
	out := Passkey{ID: id, Name: k.Name, Made: k.Made}
	if !k.Used.IsZero() {
		out.Used = &k.Used
	}
	return out
}

// PasskeyList is every passkey of the caller.
type PasskeyList struct {
	Items []Passkey `json:"items"`
}

func (d *Door) passkeysOwn(ctx context.Context, _ none) (PasskeyList, error) {
	out := PasskeyList{Items: []Passkey{}}
	return out, d.read(ctx, api.SignedIn, func(tx *bolttable.ReadTx, s *standing) error {
		ids, err := under(tx, passkeysByPerson, number(s.id))
		for _, id := range ids {
			k, found, err := passkeys.Get(tx, id)
			if err != nil {
				return err
			}
			if found {
				out.Items = append(out.Items, shownPasskey(id, &k))
			}
		}
		return err
	})
}

func (d *Door) passkeyAdd(ctx context.Context, _ none) (out PasskeyAsk, err error) {
	err = d.read(ctx, rights.OwnSignIn, func(tx *bolttable.ReadTx, s *standing) error {
		ask, err := d.passkeyBegin(ctx, tx, s.id, &s.person, d.now())
		if err == nil && ask == nil {
			err = api.Refuse(NoPasskeys, "")
		}
		if err == nil {
			out = *ask
		}
		return err
	})
	return out, err
}

func (d *Door) passkeySave(ctx context.Context, in passkeyNew) (out Passkey, err error) {
	if d.passkeys == nil {
		return out, api.Refuse(NoPasskeys, "")
	}
	err = d.changeOwn(ctx, "sign_in.changed", func(c *change, p *person) error {
		id, k, err := d.passkeyTake(c, c.id, p, in.Body.Ticket, in.Body.Response)
		if err == nil {
			out = shownPasskey(id, k)
		}
		return err
	})
	return out, err
}

func (d *Door) passkeyRemove(ctx context.Context, in passkeyRef) (api.None, error) {
	return api.None{}, d.changeOwn(ctx, "passkey.removed", func(c *change, p *person) error {
		k, found, err := passkeys.Get(c.tx.Read(), in.ID)
		if err != nil {
			return err
		}
		if !found || k.Person != c.id {
			return api.Refuse(NoPasskey, "")
		}
		all, err := under(c.tx.Read(), passkeysByPerson, number(c.id))
		if err != nil {
			return err
		}
		usable, err := d.usablePasskeys(c.tx.Read(), c.id)
		if err != nil {
			return err
		}
		if d.passkeys != nil && k.Site == d.passkeys.ID {
			usable-- // this one goes
		}
		if p.Password == "" && p.Service == (identity{}) && usable == 0 {
			return api.Refuse(LastWayIn, "")
		}
		if _, err := d.sealer.Open(secretPurpose(c.id), p.Authenticator); err != nil && usable == 0 && (len(all) > 1 || d.rules.Load().SecondFactor) {
			return api.Refuse(LastSecondFactor, "") // no app, or one whose secret cannot be read
		}
		_, err = passkeys.Delete(c.tx, in.ID)
		return err
	})
}
