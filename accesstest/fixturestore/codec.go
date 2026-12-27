package fixturestore

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest/internal/memstore"
)

var (
	hashType = reflect.TypeFor[access.Hash]()
	timeType = reflect.TypeFor[time.Time]()
	addrType = reflect.TypeFor[netip.Addr]()
)

// encode writes every exported field of every record in s, a Hash as its
// text; the records' JSON tags, which hide stored fields, are not read.
func encode(s *memstore.State) ([]byte, error) {
	v, err := plain(reflect.ValueOf(s.Image()).Elem(), "State")
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// decode reads what encode wrote.
func decode(b []byte) (*memstore.State, error) {
	var img memstore.Image
	if err := fill(reflect.ValueOf(&img).Elem(), b, "State"); err != nil {
		return nil, err
	}
	return memstore.FromImage(&img), nil
}

// plain converts v, at path, to values encoding/json writes without
// reading v's own JSON tags or methods. An unexported field, a map or a
// kind it does not know is an error, so a field a later version adds is
// never dropped.
func plain(v reflect.Value, path string) (any, error) {
	if h, ok := reflect.TypeAssert[access.Hash](v); ok {
		return h.Reveal(), nil
	}
	switch t := v.Type(); {
	case t == timeType, t == addrType:
		return v.Interface(), nil
	case t.Kind() == reflect.Struct:
		return plainStruct(v, path)
	case t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8:
		return plainSlice(v, path)
	case t.Kind() == reflect.Pointer:
		if v.IsNil() {
			return nil, nil
		}
		return plain(v.Elem(), path)
	}
	switch v.Kind() {
	case reflect.Slice:
		return v.Bytes(), nil
	case reflect.String:
		return v.String(), nil
	case reflect.Bool:
		return v.Bool(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int(), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v.Uint(), nil
	default:
		return nil, fmt.Errorf("fixturestore: %s is a %s, which the file cannot hold", path, v.Kind())
	}
}

func plainStruct(v reflect.Value, path string) (any, error) {
	out := make(map[string]any, v.NumField())
	for i := range v.NumField() {
		f := v.Type().Field(i)
		if !f.IsExported() {
			return nil, fmt.Errorf("fixturestore: %s.%s is unexported", path, f.Name)
		}
		x, err := plain(v.Field(i), path+"."+f.Name)
		if err != nil {
			return nil, err
		}
		out[f.Name] = x
	}
	return out, nil
}

func plainSlice(v reflect.Value, path string) (any, error) {
	if v.IsNil() {
		return nil, nil
	}
	out := make([]any, v.Len())
	for i := range v.Len() {
		x, err := plain(v.Index(i), fmt.Sprintf("%s[%d]", path, i))
		if err != nil {
			return nil, err
		}
		out[i] = x
	}
	return out, nil
}

// fill decodes raw, at path, into v as plain encoded it; an error names
// the path of the value that failed.
func fill(v reflect.Value, raw json.RawMessage, path string) error {
	if string(raw) == "null" {
		v.SetZero()
		return nil
	}
	switch t := v.Type(); {
	case t == hashType:
		var text string
		err := json.Unmarshal(raw, &text)
		v.Set(reflect.ValueOf(access.NewHash(text)))
		return at(path, err)
	case t.Kind() == reflect.Struct && t != timeType && t != addrType:
		return fillStruct(v, raw, path)
	case t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8:
		return fillSlice(v, raw, path)
	case t.Kind() == reflect.Pointer:
		v.Set(reflect.New(t.Elem()))
		return fill(v.Elem(), raw, path)
	}
	// A time, an address, a byte slice or a scalar: encoding/json reads
	// what plain wrote for it, and refuses a number v's type cannot hold.
	return at(path, json.Unmarshal(raw, v.Addr().Interface()))
}

func fillStruct(v reflect.Value, raw json.RawMessage, path string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return at(path, err)
	}
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		r, ok := fields[name]
		if !ok {
			r = json.RawMessage("null")
		}
		if err := fill(v.Field(i), r, path+"."+name); err != nil {
			return err
		}
	}
	return nil
}

func fillSlice(v reflect.Value, raw json.RawMessage, path string) error {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return at(path, err)
	}
	v.Set(reflect.MakeSlice(v.Type(), len(items), len(items)))
	for i, r := range items {
		if err := fill(v.Index(i), r, fmt.Sprintf("%s[%d]", path, i)); err != nil {
			return err
		}
	}
	return nil
}

func at(path string, err error) error {
	if err != nil {
		return fmt.Errorf("fixturestore: %s: %w", path, err)
	}
	return nil
}
