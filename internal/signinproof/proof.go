// Package signinproof makes the tasks a browser solves before a password is compared, and
// checks what it sends back. Making one runs a key derivation, checking one does not, and
// a task counts once, right or wrong. A task names nobody.
//
// Adapted from altcha-lib-go v2.5.0 (MIT): CreateChallenge, signChallenge, VerifySolution,
// isExpired and DeriveKeyPBKDF2. See THIRD_PARTY_NOTICES.md.
package signinproof

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"sync"
	"time"

	"github.com/cplieger/go/core/masked"
)

// A task is a ticket and its target; a proof is the ticket and the counter that derives
// the target from it. Every field has one size, so no two can be split another way.
const (
	version = 1
	kind    = 1 // a password sign-in, the only kind there is

	// The work: up to allSteps derivations of rounds iterations, half of them on average.
	rounds   = 1000
	allSteps = 12288

	sealedLen = 26 // version, kind, cost, steps, sequence number, end
	tagLen    = 16
	ticketLen = sealedLen + tagLen
	targetLen = 16
	taskLen   = ticketLen + targetLen
	proofLen  = ticketLen + 4
	saltLen   = 16
)

// life is how long a task can be solved.
const life = 5 * time.Minute

const (
	perSecond = 2000    // tasks made in one second at most
	places    = 1 << 20 // sequence numbers whose use is remembered
)

// A task's place is taken by another one only after its end, at the highest rate too.
const _ uint = places - perSecond*(uint(life/time.Second)+1)

// label keeps the HMAC of a ticket apart from any other use of the key.
const label = "access sign-in proof v1"

var encoding = base64.RawURLEncoding.Strict()

// Refusal is why a proof was not taken.
type Refusal uint8

// The refusals of [Maker.Check], None for a proof that was taken.
const (
	None Refusal = iota
	Missing
	Malformed
	Forged // of another process too, as after a restart
	Expired
	Used
	Wrong
)

var refusals = [...]string{"", "proof_missing", "proof_malformed", "proof_forged", "proof_expired", "proof_used", "proof_wrong"}

func (r Refusal) String() string { return refusals[r] }

// Maker makes tasks and checks proofs. Its key lives as long as the process.
type Maker struct {
	now    func() time.Time
	derive func(password string, salt []byte, cost, size int) ([]byte, error)
	key    masked.Secret
	mu     sync.Mutex
	next   uint64
	used   [places / 64]uint64
	second int64 // the second made counts
	made   int
}

// New returns a Maker on now's clock.
func New(now func() time.Time) *Maker {
	m := &Maker{now: now, next: 1, derive: func(password string, salt []byte, cost, size int) ([]byte, error) {
		return pbkdf2.Key(sha256.New, password, salt, cost, size)
	}}
	key := make([]byte, sha256.Size)
	rand.Read(key) // never returns an error; it crashes instead
	m.key = masked.NewSecret(string(key))
	return m
}

// Task returns a new task, or false when this second has made its share.
func (m *Maker) Task() (task string, ok bool, err error) {
	seq, now, ok := m.issue()
	if !ok {
		return "", false, nil
	}
	raw := make([]byte, 0, taskLen)
	raw = append(raw, version, kind)
	raw = binary.BigEndian.AppendUint32(raw, rounds)
	raw = binary.BigEndian.AppendUint32(raw, allSteps)
	raw = binary.BigEndian.AppendUint64(raw, seq)
	raw = binary.BigEndian.AppendUint64(raw, uint64(now.Add(life).Unix())) //nolint:gosec // G115: a time after 1970
	tag, counter := m.seal(raw)
	raw = append(raw, tag...)
	target, err := m.derive(string(raw), salt(counter), rounds, targetLen)
	if err != nil {
		return "", false, err
	}
	return encoding.EncodeToString(append(raw, target...)), true, nil
}

// issue takes the next sequence number and frees its place, whose earlier owner has ended.
func (m *Maker) issue() (seq uint64, now time.Time, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now = m.now() // under the lock, or a late caller of the last second begins it anew
	if m.second != now.Unix() {
		m.second, m.made = now.Unix(), 0
	}
	if m.made == perSecond {
		return 0, now, false
	}
	m.made++
	seq = m.next
	m.next++
	word, bit := place(seq)
	m.used[word] &^= bit
	return seq, now, true
}

// Check takes proof once: a second time, and after a wrong counter, it is Used. A proof
// that is no ticket of m's changes nothing, so nobody uses up another one's.
func (m *Maker) Check(proof string) Refusal {
	if proof == "" {
		return Missing
	}
	if len(proof) != encoding.EncodedLen(proofLen) {
		return Malformed
	}
	raw, err := encoding.DecodeString(proof)
	if err != nil || len(raw) != proofLen {
		return Malformed
	}
	fields, tag := raw[:sealedLen], raw[sealedLen:ticketLen]
	counter := binary.BigEndian.Uint32(raw[ticketLen:])
	if fields[0] != version || fields[1] != kind || binary.BigEndian.Uint32(fields[2:]) != rounds || binary.BigEndian.Uint32(fields[6:]) != allSteps || counter >= allSteps {
		return Malformed
	}
	want, right := m.seal(fields)
	if !hmac.Equal(tag, want) {
		return Forged
	}
	if end := time.Unix(int64(binary.BigEndian.Uint64(fields[18:])), 0); m.now().After(end) { //nolint:gosec // G115: Task wrote it
		return Expired
	}
	if !m.use(binary.BigEndian.Uint64(fields[10:])) {
		return Used
	}
	if subtle.ConstantTimeEq(int32(counter), int32(right)) != 1 { //nolint:gosec // G115: both are below allSteps
		return Wrong
	}
	return None
}

// use marks seq, and reports whether it was free. A number whose place has been given on
// counts as used.
func (m *Maker) use(seq uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.next-seq > places {
		return false
	}
	word, bit := place(seq)
	free := m.used[word]&bit == 0
	m.used[word] |= bit
	return free
}

func place(seq uint64) (word int, bit uint64) {
	at := seq % places
	return int(at / 64), 1 << (at % 64)
}

// seal is the tag of a ticket's first fields and the counter they hide.
func (m *Maker) seal(fields []byte) (tag []byte, counter uint32) {
	mac := hmac.New(sha256.New, []byte(m.key.Reveal()))
	mac.Write([]byte(label))
	mac.Write(fields)
	sum := mac.Sum(nil)
	return sum[:tagLen], uint32(binary.BigEndian.Uint64(sum[tagLen:]) % allSteps) //nolint:gosec // G115: below allSteps
}

func salt(counter uint32) []byte {
	return append(binary.BigEndian.AppendUint32(make([]byte, 0, saltLen), counter), make([]byte, saltLen-4)...)
}

// Solve returns the proof of task, as a browser does: it tries every counter. It answers
// false for a task that is none, or that no counter solves.
func Solve(task string) (proof string, ok bool) {
	if len(task) != encoding.EncodedLen(taskLen) {
		return "", false
	}
	raw, err := encoding.DecodeString(task)
	if err != nil || len(raw) != taskLen {
		return "", false
	}
	ticket, target := raw[:ticketLen], raw[ticketLen:]
	cost, steps := binary.BigEndian.Uint32(ticket[2:]), binary.BigEndian.Uint32(ticket[6:])
	if cost > rounds || steps > allSteps {
		return "", false // more work than any task of a Maker's
	}
	for c := range steps {
		got, err := pbkdf2.Key(sha256.New, string(ticket), salt(c), int(cost), targetLen)
		if err != nil {
			return "", false
		}
		if subtle.ConstantTimeCompare(got, target) == 1 {
			return encoding.EncodeToString(binary.BigEndian.AppendUint32(ticket[:ticketLen:ticketLen], c)), true
		}
	}
	return "", false
}
