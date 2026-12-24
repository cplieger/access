// Package puzzle is a little work a browser does before a password is looked
// at: about a tenth of a second on a computer, half a second on an old
// phone, in the background. It makes a flood of tries expensive for whoever
// sends it and nearly free for us: making a puzzle costs a fifth of a
// millisecond, checking an answer a millionth of a second.
//
// It is a first hurdle and no lock: whoever writes a program for it gets
// past, at the price of the work. It says nothing about who somebody is.
//
// Adapted from altcha-lib-go v2.5.0 (MIT), with a form of its own; see
// THIRD_PARTY_NOTICES.md.
package puzzle

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// A task is a ticket and a target, an answer the same ticket and a counter,
// both in base64url. The ticket, whole numbers with the highest byte first:
//
//	0   1 byte   version
//	1   4 bytes  rounds of PBKDF2
//	5   4 bytes  how many counters there are, from 0
//	9   8 bytes  a number of its own
//	17  8 bytes  when it ends, in seconds since 1970
//	25  16 bytes our mark over all of that
//
// The counter is right when PBKDF2-HMAC-SHA-256 over the ticket as password,
// with the counter in 4 bytes and 12 zero bytes as salt, gives the target.
const (
	version = 1
	rounds  = 1000
	span    = 2048

	openBytes   = 25 // what the mark covers
	markBytes   = 16
	ticketBytes = openBytes + markBytes
	targetBytes = 16
	taskBytes   = ticketBytes + targetBytes
	answerBytes = ticketBytes + 4

	lasts     = 5 * time.Minute
	perSecond = 2000    // the most puzzles made in a second: a third of one processor
	remembers = 1 << 20 // how many of the last numbers are known as used or not
)

// A ticket is forgotten only after it has ended: this does not compile when
// more can be made while one lives than are remembered. The second more is
// for a burst at the turn of a second.
const _ = uint(remembers - perSecond*(int(lasts/time.Second)+1))

var (
	// ErrBusy says that too many puzzles were asked for in this second.
	ErrBusy = errors.New("puzzle: too many at this moment")
	// ErrWrong is every answer that does not count: a wrong one, one that
	// came too late or twice, or one to another program's puzzle.
	ErrWrong = errors.New("puzzle: this answer does not count")
)

var text = base64.RawURLEncoding.Strict()

// Puzzles makes puzzles and checks the answers. It keeps nothing for each:
// its key is drawn at the start, so no answer outlives the program.
type Puzzles struct {
	key    [32]byte
	now    func() time.Time
	mu     sync.Mutex
	last   uint64 // the newest number given out
	second int64  // the current one, and how many were made in it
	made   int
	used   [remembers / 64]uint64 // one bit for each of the last numbers
}

// New starts without any puzzle. A nil now is time.Now.
func New(now func() time.Time) *Puzzles {
	p := &Puzzles{now: now}
	if now == nil {
		p.now = time.Now
	}
	_, _ = rand.Read(p.key[:]) // never fails (Go 1.24+): the program ends instead
	return p
}

// Task makes a puzzle, for anybody who asks.
func (p *Puzzles) Task() (string, error) {
	now := p.now()
	n, err := p.number(now.Unix())
	if err != nil {
		return "", err
	}
	b := make([]byte, 0, taskBytes)
	b = append(b, version)
	b = binary.BigEndian.AppendUint32(b, rounds)
	b = binary.BigEndian.AppendUint32(b, span)
	b = binary.BigEndian.AppendUint64(b, n)
	b = binary.BigEndian.AppendUint64(b, uint64(now.Add(lasts).Unix())) //nolint:gosec // after 1970
	mark, counter := p.seal(b)
	b = append(b, mark...)
	target, err := derive(b, counter, rounds)
	return text.EncodeToString(append(b, target...)), err
}

// number is the next number, not used yet.
func (p *Puzzles) number(second int64) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.second != second {
		p.second, p.made = second, 0
	}
	if p.made >= perSecond {
		return 0, ErrBusy
	}
	p.made++
	p.last++
	word, bit := place(p.last)
	p.used[word] &^= bit // it belonged to a number long over
	return p.last, nil
}

// Check is nil for the right answer to one of our puzzles, once.
func (p *Puzzles) Check(answer string) error {
	if len(answer) != text.EncodedLen(answerBytes) {
		return ErrWrong
	}
	b, err := text.DecodeString(answer)
	if err != nil || len(b) != answerBytes { // it skips line ends
		return ErrWrong
	}
	open, mark := b[:openBytes], b[openBytes:ticketBytes]
	want, counter := p.seal(open)
	if !hmac.Equal(mark, want) {
		return ErrWrong // not ours: nothing in it is to be believed, least of all its number
	}
	ends := int64(binary.BigEndian.Uint64(open[17:])) //nolint:gosec // we wrote it
	if p.now().Unix() >= ends || !p.use(binary.BigEndian.Uint64(open[9:])) {
		return ErrWrong
	}
	// Used up before it is looked at: a wrong answer cannot be mended.
	if subtle.ConstantTimeCompare(b[ticketBytes:], binary.BigEndian.AppendUint32(nil, counter)) != 1 {
		return ErrWrong
	}
	return nil
}

// use marks a number as used, false when it was already or is forgotten.
func (p *Puzzles) use(n uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	word, bit := place(n)
	if n > p.last || p.last-n >= remembers || p.used[word]&bit != 0 {
		return false
	}
	p.used[word] |= bit
	return true
}

func place(n uint64) (word, bit uint64) { return n % remembers / 64, 1 << (n % 64) }

// seal is our mark over an open part of a ticket, and the counter that is
// right for it: only the key knows it, so checking needs no work.
func (p *Puzzles) seal(open []byte) (mark []byte, counter uint32) {
	h := hmac.New(sha256.New, p.key[:])
	h.Write([]byte("access puzzle 1\x00"))
	h.Write(open)
	sum := h.Sum(nil)
	return sum[:markBytes], uint32(binary.BigEndian.Uint64(sum[markBytes:]) % span) //nolint:gosec // below span
}

// Answer is the right answer to one of our own tasks, known without work. It
// is for tests that sign in many times.
func (p *Puzzles) Answer(task string) string {
	b, err := text.DecodeString(task)
	if err != nil || len(b) != taskBytes {
		return ""
	}
	_, counter := p.seal(b[:openBytes])
	return text.EncodeToString(binary.BigEndian.AppendUint32(b[:ticketBytes:ticketBytes], counter))
}

func derive(ticket []byte, counter uint32, rounds int) ([]byte, error) {
	salt := make([]byte, 16)
	binary.BigEndian.PutUint32(salt, counter)
	return pbkdf2.Key(sha256.New, string(ticket), salt, rounds, targetBytes)
}

// The most work Solve does for a task: a program must not be kept busy by
// whoever it talks to.
const (
	mostRounds = 20_000
	mostSpan   = 1 << 14
)

// Solve finds the answer to a task, for programs that sign in without a
// page. It takes about a third of a second.
func Solve(ctx context.Context, task string) (string, error) {
	b, err := text.DecodeString(task)
	if err != nil || len(b) != taskBytes || b[0] != version {
		return "", errors.New("puzzle: this is no task")
	}
	ticket, target := b[:ticketBytes], b[ticketBytes:]
	each, all := binary.BigEndian.Uint32(b[1:]), binary.BigEndian.Uint32(b[5:])
	if each == 0 || each > mostRounds || all > mostSpan {
		return "", errors.New("puzzle: this task asks for too much work")
	}
	for counter := range all {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		got, err := derive(ticket, counter, int(each))
		if err != nil {
			return "", err
		}
		if subtle.ConstantTimeCompare(got, target) == 1 {
			return text.EncodeToString(binary.BigEndian.AppendUint32(ticket[:ticketBytes:ticketBytes], counter)), nil
		}
	}
	return "", errors.New("puzzle: no counter fits this task")
}
