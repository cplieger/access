package access

import "github.com/cplieger/go/errcode"

// MaxFields is the most refused fields one refusal carries.
const MaxFields = 100

// FieldView is one refused field as an error body's "fields" item.
type FieldView struct {
	Range   *RangeView `json:"range,omitempty"`
	Path    string     `json:"path"`
	Code    string     `json:"code"`
	Message string     `json:"message"`
}

// RangeView is the bounds a range field broke; a nil bound is none.
type RangeView struct {
	Min *int64 `json:"min,omitempty"`
	Max *int64 `json:"max,omitempty"`
	Of  string `json:"of"`
}

// FieldViews is fs as an error body's "fields" member, in order: at most
// MaxFields items, each with FieldMessage's text, a field failing
// [errcode.Field.Valid] left out. It answers nil for no field, which an
// ErrorWriter leaves out of the body.
func FieldViews(fs errcode.FieldErrors) []FieldView {
	var out []FieldView
	for _, f := range fs {
		if len(out) == MaxFields {
			break
		}
		if !f.Valid() {
			continue
		}
		v := FieldView{Path: f.Path, Code: string(f.Code), Message: FieldMessage(f.Code)}
		if f.Range != nil {
			v.Range = &RangeView{Min: f.Range.Min, Max: f.Range.Max, Of: string(f.Range.Of)}
		}
		out = append(out, v)
	}
	return out
}

var fieldMessages = map[errcode.Code]string{
	errcode.FieldMalformed: "This value is not of the expected type or form.",
	errcode.FieldRequired:  "This value is required.",
	errcode.FieldUnknown:   "This value is not part of the request.",
	errcode.FieldEnum:      "This value is not one of the allowed values.",
	errcode.FieldUnion:     "This value cannot be sent with another value of the request.",
	errcode.FieldRange:     "This value is outside its allowed range.",
	errcode.FieldPattern:   "This value holds a character or form that is not allowed.",
	errcode.FieldDuplicate: "This value is given more than once.",
}

// FieldMessage is the text a refused field with code carries: one sentence
// per errcode field code, the Detail of a code Codes lists, else "".
func FieldMessage(code errcode.Code) string {
	if m, ok := fieldMessages[code]; ok {
		return m
	}
	if i, ok := codeIndex[Code(code)]; ok {
		return codeTable[i].detail
	}
	return ""
}
