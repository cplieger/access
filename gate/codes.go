package gate

import (
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/admission"
	"github.com/cplieger/go/errcode"
)

// Codes is every code route r can answer, in access.Codes() order.
func Codes(r Route) []errcode.Code {
	can := []errcode.Code{access.CodeMethodNotAllowed}
	if r.Class != Public {
		can = append(can, admission.Codes...)
	}
	switch r.Class {
	case Session:
		can = append(can, access.CodePersonRequired)
	case Key:
		can = append(can, access.CodeKeyRequired)
		if r.Scope != "" {
			can = append(can, access.CodeScopeRequired)
		}
	case Scoped:
		can = append(can, access.CodeScopeRequired, access.CodeForbidden)
	default:
	}
	if crossChecked(&r) {
		can = append(can, access.CodeCrossOrigin)
	}
	return inCodesOrder(can)
}

// MountCodes is every code the gate answers outside any row: a request that
// matches no row. An app's error union is every row's Codes and these.
func MountCodes() []errcode.Code { return []errcode.Code{access.CodeNotFound} }

func inCodesOrder(can []errcode.Code) []errcode.Code {
	var out []errcode.Code
	for _, c := range access.Codes() {
		if slices.Contains(can, c) {
			out = append(out, c)
		}
	}
	return out
}
