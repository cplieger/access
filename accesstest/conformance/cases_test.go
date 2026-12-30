package conformance

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/errcode"
)

// casesFile carries the case table to the browser client's conformance
// suite, which runs the same cases against a real handler.
const casesFile = "../testdata/conformance/cases.json"

// admissionCase is one matrix cell: route tried with presented under
// policy, answering code ("" for admitted).
type admissionCase struct {
	Policy    string       `json:"policy"`
	Route     string       `json:"route"`
	Presented string       `json:"presented"`
	Code      errcode.Code `json:"code"`
}

// peerCase is a per-person write another person's repeat of answers code,
// under policy, the one that holds two people.
type peerCase struct {
	Policy string       `json:"policy"`
	Route  string       `json:"route"`
	Code   errcode.Code `json:"code"`
}

type cases struct {
	Admission []admissionCase `json:"admission"`
	Peers     []peerCase      `json:"peers"`
}

// caseTable is every case, in route order, from the expectation file and
// the peer rows the Go suites run.
func caseTable(t testing.TB) cases {
	t.Helper()
	var out cases
	w := newWorld(t, policies[1], options{owner: true})
	for _, pol := range policies {
		rows := expectations(t, pol)
		for _, rt := range w.h.Routes() {
			if _, there := rows[rt.Name]; !there {
				continue
			}
			for p := range bypass + 1 {
				out.Admission = append(out.Admission, admissionCase{Policy: pol.name, Route: rt.Name, Presented: p.String(), Code: admission(rows[rt.Name], p)})
			}
		}
	}
	for _, row := range peerRows(t) {
		out.Peers = append(out.Peers, peerCase{Policy: policies[1].name, Route: row.route, Code: access.CodeNotFound})
	}
	return out
}

// TestCasesFile pins the case file the browser client's suite reads to the
// table the Go suites run. UPDATE_GOLDEN=1 go test ./accesstest/conformance/
// -run '^TestCasesFile$' rewrites it.
func TestCasesFile(t *testing.T) {
	t.Parallel()
	b, err := json.MarshalIndent(caseTable(t), "", "  ")
	if err != nil {
		t.Fatalf("encode the cases: %v", err)
	}
	b = append(b, '\n')
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(casesFile), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(casesFile, b, 0o644); err != nil {
			t.Fatalf("write %s: %v", casesFile, err)
		}
		return
	}
	got, err := os.ReadFile(casesFile)
	if err != nil {
		t.Fatalf("read %s: %v; UPDATE_GOLDEN=1 go test ./accesstest/conformance/ -run '^TestCasesFile$' writes it", casesFile, err)
	}
	if !bytes.Equal(got, b) {
		t.Errorf("%s differs from the case table; UPDATE_GOLDEN=1 go test ./accesstest/conformance/ -run '^TestCasesFile$' rewrites it, then review the diff", casesFile)
	}
}
