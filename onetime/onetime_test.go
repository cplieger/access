package onetime_test

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/cplieger/access/onetime"
)

func TestACodeIsRecognisedHoweverItIsTyped(t *testing.T) {
	form := regexp.MustCompile(`^([0-9A-HJKMNP-TV-Z]{4}-){4}[0-9A-HJKMNP-TV-Z]{4}$`)
	for range 2000 {
		secret, stored := onetime.New()
		shown := secret.Reveal()
		if !form.MatchString(shown) {
			t.Fatalf("shown as %q", shown)
		}
		bare := strings.ReplaceAll(shown, "-", "")
		for _, typed := range []string{
			shown, bare, strings.ToLower(shown), " " + strings.ReplaceAll(shown, "-", " ") + " ",
			strings.NewReplacer("0", "O", "1", "l").Replace(bare), strings.NewReplacer("0", "o", "1", "I").Replace(bare),
		} {
			if got, ok := onetime.Recognise(typed); !ok || got != stored {
				t.Fatalf("%q typed as %q was not recognised", shown, typed)
			}
		}
	}
}

// One wrong symbol, or two neighbours swapped, is a typing mistake the page
// can point out before anything is sent.
func TestATypingMistakeIsNoticed(t *testing.T) {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	for range 50 {
		secret, _ := onetime.New()
		code := strings.ReplaceAll(secret.Reveal(), "-", "")
		for i := range code {
			for _, c := range alphabet {
				if wrong := code[:i] + string(c) + code[i+1:]; wrong != code {
					if _, ok := onetime.Recognise(wrong); ok {
						t.Fatalf("%s passed for %s", wrong, code)
					}
				}
			}
			if i > 0 && code[i] != code[i-1] {
				wrong := code[:i-1] + string(code[i]) + string(code[i-1]) + code[i+1:]
				if _, ok := onetime.Recognise(wrong); ok {
					t.Fatalf("%s passed for %s", wrong, code)
				}
			}
		}
	}
}

func TestOtherTextIsNoCode(t *testing.T) {
	secret, _ := onetime.New()
	code := secret.Reveal()
	for _, s := range []string{
		"", "correct horse battery staple", strings.Repeat("0", 19), strings.Repeat("U", 20), strings.Repeat("é", 20),
		code + "0", code[1:], code + code, strings.Repeat(" ", 1<<20) + code,
	} {
		if _, ok := onetime.Recognise(s); ok {
			t.Errorf("%.40q passed for a code", s)
		}
	}
}

// The examples were computed by another program, and the page's function is
// held to them too, so that both sides agree on what a code is.
func TestExamplesSharedWithThePage(t *testing.T) {
	raw, err := os.ReadFile("testdata/examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples [][2]any
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	if len(examples) < 100 {
		t.Fatalf("only %d examples", len(examples))
	}
	for _, e := range examples {
		typed, want := e[0].(string), e[1].(bool)
		if _, got := onetime.Recognise(typed); got != want {
			t.Errorf("%q: got %v, want %v", typed, got, want)
		}
	}
}

func FuzzRecognise(f *testing.F) {
	secret, _ := onetime.New()
	f.Add(secret.Reveal())
	f.Add("0000 0000 0000 0000 0000")
	f.Fuzz(func(t *testing.T, s string) {
		d, ok := onetime.Recognise(s)
		if !ok {
			return
		}
		if again, ok := onetime.Recognise(strings.ToLower(s)); !ok || again != d {
			t.Errorf("%q changes with its case", s)
		}
	})
}
