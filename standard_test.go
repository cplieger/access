package access_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestEveryRuleStandsOnOnePage: the two pages of the security standard share one series of
// numbers, tests and guides name a rule by its number, and the list of the first page says
// where each one stands.
func TestEveryRuleStandsOnOnePage(t *testing.T) {
	t.Parallel()
	page := map[string]string{"here": "docs/app-security-standard.md", "ours": "docs/our-apps-standard.md"}
	rule := regexp.MustCompile(`(?m)^\*\*(\d+\.\d+)\. `)
	row := regexp.MustCompile(`(?m)^\| (\d+\.\d+) \| [^|]+ \| (here|\[our own apps\]\(our-apps-standard\.md#[a-z-]+\)) \|$`)
	where := map[string]string{}
	var listed []string
	for name, file := range page {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range rule.FindAllStringSubmatch(string(text), -1) {
			if before, twice := where[m[1]]; twice {
				t.Errorf("rule %s stands on the page %q and on %q", m[1], before, name)
			}
			where[m[1]] = name
		}
		if name == "ours" {
			continue
		}
		for _, m := range row.FindAllStringSubmatch(string(text), -1) {
			listed = append(listed, m[1]+" "+map[bool]string{true: "here", false: "ours"}[m[2] == "here"])
		}
	}
	var stand []string
	for number, name := range where {
		stand = append(stand, number+" "+name)
	}
	slices.Sort(stand)
	slices.Sort(listed)
	if len(stand) < 119 || !slices.Equal(stand, listed) {
		t.Errorf("the list has\n%s\nand the pages\n%s", strings.Join(listed, "\n"), strings.Join(stand, "\n"))
	}
}
