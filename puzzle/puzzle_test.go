package puzzle

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.at }
func (c *clock) later(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

func start() (*Puzzles, *clock) {
	c := &clock{at: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	return New(c.now), c
}

func task(t *testing.T, p *Puzzles) string {
	t.Helper()
	s, err := p.Task()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// answer is the right one, found with the key instead of with work.
func answer(t *testing.T, p *Puzzles, task string) []byte {
	t.Helper()
	b, err := text.DecodeString(p.Answer(task))
	if err != nil || len(b) != answerBytes {
		t.Fatalf("task %q: %v", task, err)
	}
	return b
}

func refused(t *testing.T, p *Puzzles, what, answer string) {
	t.Helper()
	if err := p.Check(answer); !errors.Is(err, ErrWrong) {
		t.Errorf("%s: %v", what, err)
	}
}

func TestAnAnswerFoundByWorkCountsOnce(t *testing.T) {
	p, _ := start()
	task := task(t, p)
	found, err := Solve(t.Context(), task)
	if err != nil {
		t.Fatal(err)
	}
	if want := text.EncodeToString(answer(t, p, task)); found != want {
		t.Fatalf("found %s, want %s", found, want)
	}
	if err := p.Check(found); err != nil {
		t.Fatal(err)
	}
	refused(t, p, "the same once more", found)
}

// The library this comes from once took answers it had not checked
// (altcha-lib-go, versions 2.0 to 2.3 were withdrawn for it).
func TestAWrongCounterIsRefusedAndUsesThePuzzleUp(t *testing.T) {
	p, _ := start()
	for _, by := range []uint32{1, span - 1, span, 1 << 31} {
		right := answer(t, p, task(t, p))
		wrong := bytes.Clone(right)
		binary.BigEndian.PutUint32(wrong[ticketBytes:], binary.BigEndian.Uint32(right[ticketBytes:])+by)
		refused(t, p, "a wrong counter", text.EncodeToString(wrong))
		refused(t, p, "the right one after it", text.EncodeToString(right))
	}
}

func TestAChangedTicketIsRefusedAndUsesNothingUp(t *testing.T) {
	p, _ := start()
	right := answer(t, p, task(t, p))
	for i := range ticketBytes {
		b := bytes.Clone(right)
		b[i] ^= 1
		refused(t, p, "a changed byte", text.EncodeToString(b))
	}
	b := bytes.Clone(right)
	copy(b[9:17], right[17:25])
	copy(b[17:25], right[9:17])
	refused(t, p, "number and end exchanged", text.EncodeToString(b))
	good := text.EncodeToString(right)
	for what, s := range map[string]string{
		"nothing": "", "a byte less": text.EncodeToString(right[:answerBytes-1]), "a byte more": text.EncodeToString(append(bytes.Clone(right), 0)),
		"padded": good + "=", "a line": good + "\n", "no base64url": strings.Repeat("+", len(good)), "zeros": text.EncodeToString(make([]byte, answerBytes)),
	} {
		refused(t, p, what, s)
	}
	other, _ := start()
	refused(t, other, "another program's", good)
	if err := p.Check(good); err != nil {
		t.Errorf("the right one afterwards: %v", err)
	}
}

func TestAnAnswerComesInTime(t *testing.T) {
	p, c := start()
	early, late := answer(t, p, task(t, p)), answer(t, p, task(t, p))
	c.later(lasts - time.Second)
	if err := p.Check(text.EncodeToString(early)); err != nil {
		t.Error(err)
	}
	c.later(time.Second)
	refused(t, p, "after five minutes", text.EncodeToString(late))
}

func TestOneOfManyAtOnceCounts(t *testing.T) {
	p, _ := start()
	good := text.EncodeToString(answer(t, p, task(t, p)))
	var wg sync.WaitGroup
	got := make([]error, 64)
	for i := range got {
		wg.Go(func() { got[i] = p.Check(good) })
	}
	wg.Wait()
	n := 0
	for _, err := range got {
		if err == nil {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d of them counted", n)
	}
}

// number is asked directly: a million tasks would take minutes.
func TestTheRateHoldsAndNothingLiveIsForgotten(t *testing.T) {
	p, c := start()
	first := answer(t, p, task(t, p))
	most := func(n int) {
		t.Helper()
		for range n {
			if _, err := p.number(c.now().Unix()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := p.number(c.now().Unix()); !errors.Is(err, ErrBusy) {
			t.Fatalf("one more in the same second: %v", err)
		}
	}
	most(perSecond - 1)
	if _, err := p.Task(); !errors.Is(err, ErrBusy) {
		t.Fatalf("a task in a full second: %v", err)
	}
	for range int(lasts/time.Second) - 1 {
		c.later(time.Second)
		most(perSecond)
	}
	if err := p.Check(text.EncodeToString(first)); err != nil {
		t.Errorf("the oldest one alive: %v", err)
	}
}

func TestNumbersComeRoundUnused(t *testing.T) {
	p, _ := start()
	n, _ := p.number(0)
	if !p.use(n) || p.use(n) || p.use(n+1) {
		t.Fatal("a number is used once, and not before it is given out")
	}
	p.last = n + remembers - 1
	if p.use(n) {
		t.Error("used a second time while it is remembered")
	}
	next, _ := p.number(0) // stands in the same place
	if p.use(n) || !p.use(next) || p.use(next) {
		t.Error("a forgotten number used up a new one, or came back")
	}
}

func TestSolveIsNotKeptBusy(t *testing.T) {
	p, _ := start()
	b, _ := text.DecodeString(task(t, p))
	for what, change := range map[string]func([]byte){
		"rounds":    func(b []byte) { binary.BigEndian.PutUint32(b[1:], mostRounds+1) },
		"no rounds": func(b []byte) { binary.BigEndian.PutUint32(b[1:], 0) },
		"counters":  func(b []byte) { binary.BigEndian.PutUint32(b[5:], mostSpan+1) },
		"version":   func(b []byte) { b[0] = 2 },
		"no answer": func(b []byte) { b[taskBytes-1] ^= 1; binary.BigEndian.PutUint32(b[5:], 3) },
	} {
		b := bytes.Clone(b)
		change(b)
		if got, err := Solve(t.Context(), text.EncodeToString(b)); err == nil {
			t.Errorf("%s: %q", what, got)
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := Solve(ctx, text.EncodeToString(b)); !errors.Is(err, context.Canceled) {
		t.Errorf("called off: %v", err)
	}
}

// The page's function is held to the same examples; they were computed by
// another program.
func TestExamplesSharedWithThePage(t *testing.T) {
	raw, err := os.ReadFile("testdata/examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples []struct{ Task, Answer string }
	if err := json.Unmarshal(raw, &examples); err != nil || len(examples) < 5 {
		t.Fatalf("%d examples, %v", len(examples), err)
	}
	for _, e := range examples {
		if got, err := Solve(t.Context(), e.Task); err != nil || got != e.Answer {
			t.Errorf("%s: %q, %v, want %q", e.Task, got, err, e.Answer)
		}
	}
}

func BenchmarkTask(b *testing.B) {
	for b.Loop() {
		New(nil).Task() //nolint:errcheck // timed only
	}
}
