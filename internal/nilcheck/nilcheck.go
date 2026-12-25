// Package nilcheck holds the one nil rule every constructor applies to the
// collaborators it is handed.
package nilcheck

import "reflect"

// Is reports a nil v, or one holding a nil pointer, map, slice, func or
// chan, so a typed nil fails at construction and not at the first call.
func Is(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}
