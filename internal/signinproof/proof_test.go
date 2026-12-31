package signinproof

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/go/core/masked"
)

// clock is a Maker's time in a test.
type clock struct {
	at time.Time
	mu sync.Mutex
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) pass(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// newMaker is a Maker whose derivation costs nothing, on a clock of its own.
func newMaker(t *testing.T) (*Maker, *clock) {
	t.Helper()
	c := &clock{at: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	m := New(c.now)
	m.derive = func(string, []byte, int, int) ([]byte, error) { return make([]byte, targetLen), nil }
	return m, c
}

func (m *Maker) mustTask(t *testing.T) []byte {
	t.Helper()
	task, ok, err := m.Task()
	if err != nil || !ok {
		t.Fatalf("Task = %v, %v; want a task", ok, err)
	}
	raw, err := encoding.DecodeString(task)
	if err != nil || len(raw) != taskLen {
		t.Fatalf("the task has %d bytes, %v; want %d", len(raw), err, taskLen)
	}
	return raw[:ticketLen]
}

// counterOf is the counter ticket hides, which only its Maker can tell without the work.
func (m *Maker) counterOf(ticket []byte) uint32 {
	_, c := m.seal(ticket[:sealedLen])
	return c
}

func proofOf(ticket []byte, counter uint32) string {
	return encoding.EncodeToString(binary.BigEndian.AppendUint32(slices.Clone(ticket), counter))
}

func (m *Maker) usedPlaces() int {
	n := 0
	for _, word := range m.used {
		for ; word != 0; word &= word - 1 {
			n++
		}
	}
	return n
}

// TestTheRightCounterCountsOnce, and a wrong one uses the task up: altcha-lib-go took back
// v2.0.0 to v2.3.0 because "VerifySolution can accept unverified solutions".
func TestTheRightCounterCountsOnce(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	ticket := m.mustTask(t)
	right := proofOf(ticket, m.counterOf(ticket))
	if got := m.Check(right); got != None {
		t.Fatalf("the right proof = %v, want it taken", got)
	}
	if got := m.Check(right); got != Used {
		t.Errorf("the right proof again = %v, want used", got)
	}
	for name, wrong := range map[string]func(c uint32) uint32{
		"one_more": func(c uint32) uint32 { return (c + 1) % allSteps },
		"one_less": func(c uint32) uint32 { return (c + allSteps - 1) % allSteps },
	} {
		t.Run(name, func(t *testing.T) {
			ticket := m.mustTask(t)
			c := m.counterOf(ticket)
			if got := m.Check(proofOf(ticket, wrong(c))); got != Wrong {
				t.Errorf("a wrong counter = %v, want wrong", got)
			}
			if got := m.Check(proofOf(ticket, c)); got != Used {
				t.Errorf("the right one after it = %v, want used", got)
			}
		})
	}
}

// TestAForgedTicketUsesNothingUp: the sequence numbers can be guessed, so only a ticket
// with its tag marks one. The two fields exchanged under one tag are the fault of
// CVE-2025-68113.
func TestAForgedTicketUsesNothingUp(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	other, _ := newMaker(t)
	ticket := m.mustTask(t)
	c := m.counterOf(ticket)
	for i := range ticketLen {
		forged := slices.Clone(ticket)
		forged[i] ^= 1
		want := Forged
		if i < 10 { // version, kind, cost and steps are the ones there are
			want = Malformed
		}
		if got := m.Check(proofOf(forged, c)); got != want {
			t.Errorf("byte %d changed = %v, want %v", i, got, want)
		}
	}
	exchanged := slices.Concat(ticket[:10], ticket[18:26], ticket[10:18], ticket[26:])
	if got := m.Check(proofOf(exchanged, c)); got != Forged {
		t.Errorf("number and end exchanged = %v, want forged", got)
	}
	elsewhere := other.mustTask(t)
	if got := m.Check(proofOf(elsewhere, other.counterOf(elsewhere))); got != Forged {
		t.Errorf("the proof of another process = %v, want forged", got)
	}
	if n := m.usedPlaces(); n != 0 {
		t.Errorf("%d numbers are used, want none", n)
	}
	if got := m.Check(proofOf(ticket, c)); got != None {
		t.Errorf("the right proof afterwards = %v, want it taken", got)
	}
}

func TestWhatIsNoProof(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	ticket := m.mustTask(t)
	right := proofOf(ticket, m.counterOf(ticket))
	for name, tc := range map[string]struct {
		proof string
		want  Refusal
	}{
		"none":            {"", Missing},
		"a_byte_short":    {encoding.EncodeToString(append(slices.Clone(ticket), 0, 0, 0)), Malformed},
		"a_byte_long":     {encoding.EncodeToString(append(slices.Clone(ticket), 0, 0, 0, 0, 0)), Malformed},
		"padded":          {right + "==", Malformed},
		"a_line_feed":     {right[:61] + "\n", Malformed},
		"not_base64url":   {strings.Repeat("+", len(right)), Malformed},
		"past_the_steps":  {proofOf(ticket, allSteps), Malformed},
		"the_highest_one": {proofOf(ticket, 1<<32-1), Malformed},
	} {
		if got := m.Check(tc.proof); got != tc.want {
			t.Errorf("%s = %v, want %v", name, got, tc.want)
		}
	}
	if got := m.Check(right); got != None {
		t.Errorf("the right proof afterwards = %v, want it taken", got)
	}
}

func TestATaskEnds(t *testing.T) {
	t.Parallel()
	m, c := newMaker(t)
	first, second := m.mustTask(t), m.mustTask(t)
	c.pass(life)
	if got := m.Check(proofOf(first, m.counterOf(first))); got != None {
		t.Errorf("at its end = %v, want it taken", got)
	}
	c.pass(time.Nanosecond)
	if got := m.Check(proofOf(second, m.counterOf(second))); got != Expired {
		t.Errorf("past its end = %v, want expired", got)
	}
}

// TestATaskLastsAtTheHighestRate: the numbers of later tasks take an earlier one's place
// only after its end.
func TestATaskLastsAtTheHighestRate(t *testing.T) {
	t.Parallel()
	m, c := newMaker(t)
	first := m.mustTask(t)
	for range int(life / time.Second) {
		for {
			if _, _, ok := m.issue(); !ok {
				break
			}
		}
		c.pass(time.Second)
	}
	if _, ok, err := m.Task(); !ok || err != nil {
		t.Errorf("a task in the next second = %v, %v; want one", ok, err)
	}
	if got := m.Check(proofOf(first, m.counterOf(first))); got != None {
		t.Errorf("the first task's proof = %v, want it taken", got)
	}
}

func TestANumberWhosePlaceIsGone(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	last, old := m.mustTask(t), m.mustTask(t)
	m.next += places - 2
	if got := m.Check(proofOf(last, m.counterOf(last))); got != None {
		t.Errorf("a number whose place is the next one's = %v, want it taken", got)
	}
	m.next++
	fresh := m.mustTask(t) // in the place of old
	if got := m.Check(proofOf(old, m.counterOf(old))); got != Used {
		t.Errorf("the old number = %v, want used", got)
	}
	if got := m.Check(proofOf(fresh, m.counterOf(fresh))); got != None {
		t.Errorf("the fresh number after it = %v, want it taken", got)
	}
	m.next += places
	again := m.mustTask(t)
	if got := m.Check(proofOf(again, m.counterOf(again))); got != None {
		t.Errorf("a number whose place was used before = %v, want it taken", got)
	}
}

func TestTasksInASecond(t *testing.T) {
	t.Parallel()
	m, c := newMaker(t)
	for i := range perSecond {
		if _, ok, _ := m.Task(); !ok {
			t.Fatalf("task %d of a second is refused, want %d", i+1, perSecond)
		}
	}
	if _, ok, err := m.Task(); ok || err != nil {
		t.Errorf("one more = %v, %v; want none and no error", ok, err)
	}
	c.pass(time.Second)
	if _, ok, _ := m.Task(); !ok {
		t.Error("the next second makes none")
	}
}

// TestCheckingDerivesNothing: a proof costs the server a hash, so nobody makes it work.
func TestCheckingDerivesNothing(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	ticket := m.mustTask(t)
	m.derive = func(string, []byte, int, int) ([]byte, error) {
		t.Error("Check derives a key")
		return nil, errors.New("not here")
	}
	if got := m.Check(proofOf(ticket, m.counterOf(ticket))); got != None {
		t.Errorf("Check = %v, want it taken", got)
	}
}

func TestADerivationThatFails(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	broken := errors.New("broken")
	m.derive = func(string, []byte, int, int) ([]byte, error) { return nil, broken }
	if task, ok, err := m.Task(); task != "" || ok || !errors.Is(err, broken) {
		t.Errorf("Task = %q, %v, %v; want the error alone", task, ok, err)
	}
}

func TestOneOfManyAtOnce_Concurrent(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	ticket := m.mustTask(t)
	proof := proofOf(ticket, m.counterOf(ticket))
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		taken int
	)
	for range 64 {
		wg.Go(func() {
			if m.Check(proof) == None {
				mu.Lock()
				defer mu.Unlock()
				taken++
			}
		})
	}
	wg.Wait()
	if taken != 1 {
		t.Errorf("%d of 64 are taken, want one", taken)
	}
}

// TestCountersAreSpread: a counter that is likelier than another saves work.
func TestCountersAreSpread(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	const tickets, parts = 64000, 64
	var in [parts]int
	fields := make([]byte, sealedLen)
	for i := range uint64(tickets) {
		binary.BigEndian.PutUint64(fields[10:], i)
		_, c := m.seal(fields)
		if c >= allSteps {
			t.Fatalf("the counter is %d, want it below %d", c, allSteps)
		}
		in[c*parts/allSteps]++
	}
	var chi float64
	for _, n := range in {
		d := float64(n) - tickets/parts
		chi += d * d / (tickets / parts)
	}
	if chi > 150 { // 63 degrees of freedom: once in a hundred million runs
		t.Errorf("chi-square = %.0f over %d parts, want about %d", chi, parts, parts-1)
	}
}

// example is the task the browser's solver is tested with too.
type example struct {
	Task    string `json:"task"`
	Counter uint32 `json:"counter"`
	Proof   string `json:"proof"`
}

const exampleFile = "../../web/testdata/puzzle/example.json"

// TestTheExample: the file of the browser's tests is what a Maker with a known key makes,
// by the derivation of RFC 8018, section 5.2, and Solve finds its counter.
func TestTheExample(t *testing.T) {
	t.Parallel()
	m, _ := newMaker(t)
	m.derive = New(m.now).derive
	key := make([]byte, sha256.Size)
	for i := range key {
		key[i] = byte(i)
	}
	m.key = masked.NewSecret(string(key))
	fields := make([]byte, sealedLen)
	var want example
	for { // a number with a low counter, so that the tests are quick
		copy(fields, []byte{version, kind})
		binary.BigEndian.PutUint32(fields[2:], rounds)
		binary.BigEndian.PutUint32(fields[6:], allSteps)
		binary.BigEndian.PutUint64(fields[10:], m.next)
		binary.BigEndian.PutUint64(fields[18:], uint64(m.now().Add(life).Unix()))
		if _, want.Counter = m.seal(fields); want.Counter > 0 && want.Counter < 100 {
			break
		}
		m.next++
	}
	task, _, err := m.Task()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encoding.DecodeString(task)
	if err != nil {
		t.Fatal(err)
	}
	want.Task, want.Proof = task, proofOf(raw[:ticketLen], want.Counter)
	target, err := pbkdf2.Key(sha256.New, string(raw[:42]), slices.Concat(binary.BigEndian.AppendUint32(nil, want.Counter), make([]byte, 12)), 1000, 16)
	if err != nil || !bytes.Equal(target, raw[42:]) {
		t.Errorf("the target = %x, %v; want %x", raw[42:], err, target)
	}
	if got, ok := Solve(task); !ok || got != want.Proof {
		t.Errorf("Solve = %q, %v; want %q", got, ok, want.Proof)
	}
	if got := m.Check(want.Proof); got != None {
		t.Errorf("Check = %v, want it taken", got)
	}
	file, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file = append(file, '\n')
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(exampleFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exampleFile, file, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(exampleFile); err != nil || !bytes.Equal(got, file) {
		t.Errorf("%s is another example, %v; run UPDATE_GOLDEN=1 go test ./internal/signinproof/ -run TestTheExample", exampleFile, err)
	}
}

func TestSolvingNoTask(t *testing.T) {
	t.Parallel()
	unsolvable := make([]byte, taskLen)
	binary.BigEndian.PutUint32(unsolvable[2:], 1)
	binary.BigEndian.PutUint32(unsolvable[6:], 3)
	heavy := slices.Clone(unsolvable)
	binary.BigEndian.PutUint32(heavy[6:], 1<<32-1)
	for name, task := range map[string]string{"empty": "", "no_base64url": "=", "short": encoding.EncodeToString(unsolvable[1:]), "no_counter_fits": encoding.EncodeToString(unsolvable), "more_work_than_ours": encoding.EncodeToString(heavy)} {
		if proof, ok := Solve(task); ok || proof != "" {
			t.Errorf("%s: Solve = %q, %v; want none", name, proof, ok)
		}
	}
}

func FuzzCheck_noPanic(f *testing.F) {
	c := &clock{at: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	m := New(c.now)
	f.Add("")
	f.Add(strings.Repeat("A", encoding.EncodedLen(proofLen)))
	f.Add(encoding.EncodeToString(slices.Concat([]byte{version, kind, 0, 0, 0x03, 0xe8, 0, 0, 0x30, 0}, make([]byte, 36))))
	f.Fuzz(func(t *testing.T, proof string) {
		if got := m.Check(proof); got == None || got.String() == "" {
			t.Errorf("Check(%q) takes a proof nobody made", proof)
		}
	})
}
