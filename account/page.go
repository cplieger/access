package account

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/cplieger/go/sealed/v2"
)

// The page sizes of every list call.
const (
	DefaultPageLimit = 50  // a PageRequest's zero Limit
	MaxPageLimit     = 200 // the largest Limit
)

const (
	// cursorLabel derives the sealer of every list cursor and starts each
	// cursor's purpose.
	cursorLabel sealed.Label = "access/list-cursor"
	cursorAge                = 24 * time.Hour
	maxPosition              = 1024
	// maxCursor is sealed.ExpiringLen(1 + maxPosition), which a function
	// call cannot give a constant; a test holds the two equal.
	maxCursor = 1416
)

var (
	// ErrCursorInvalid is a PageRequest.Cursor that does not open for this
	// list: tampered, longer than any cursor, past its 24 hours, sealed
	// before a key rotation, or made for another list, owner, filter,
	// ordering or store generation. Read the list again from its first page.
	ErrCursorInvalid = errors.New("account: the list cursor is not valid for this list")
	// ErrPageLimit is a PageRequest.Limit outside 0 to MaxPageLimit.
	ErrPageLimit = errors.New("account: the page limit is outside 1 to 200")
)

// PageRequest names one page of a list call: Cursor is a NextCursor or
// PrevCursor the same call answered, empty for the first page, and Limit
// the most items it holds, 0 being DefaultPageLimit.
type PageRequest struct {
	Cursor string
	Limit  int
}

// Page is one page of a list, read in one snapshot. Offset is the count of
// items before Items' first and Total the count the list holds; PrevCursor
// is empty exactly when Offset is 0, and names the Limit items before the
// page or the first page when fewer precede it; NextCursor is empty
// exactly when the page ends at Total. Each cursor opens for 24 hours.
type Page[T any] struct {
	NextCursor string
	PrevCursor string
	Items      []T
	Offset     int64
	Total      int64
}

// check refuses a Limit outside 0 to MaxPageLimit and a Cursor longer
// than any cursor, before any store read.
func (req PageRequest) check() error {
	switch {
	case req.Limit < 0 || req.Limit > MaxPageLimit:
		return ErrPageLimit
	case len(req.Cursor) > maxCursor:
		return ErrCursorInvalid
	}
	return nil
}

// listing is what a cursor binds beside the store's generation: the list
// call, the owner it answered, its filters by name and its ordering.
type listing struct {
	filters map[string][]string
	op      string // the list call's name, as accesshttp's Descriptor op
	order   string
	owner   int64 // the authorised principal's user ID; 0 out of band
}

type direction byte

const (
	forward direction = iota
	backward
)

// purpose binds a cursor to l and g, every part length-prefixed so no two
// part lists give one purpose.
func (l *listing) purpose(g StoreGeneration) sealed.Purpose {
	var form []string
	for _, name := range slices.Sorted(maps.Keys(l.filters)) {
		form = append(form, name, strconv.Itoa(len(l.filters[name])))
		form = append(form, l.filters[name]...)
	}
	filterHash := sha256.Sum256(lengthPrefixed(form...))
	parts := lengthPrefixed(l.op, strconv.FormatInt(l.owner, 10), string(filterHash[:]), l.order,
		g.Structure, strconv.FormatUint(g.Generation, 10))
	return sealed.Purpose(string(cursorLabel) + ":" + string(parts))
}

func lengthPrefixed(parts ...string) []byte {
	var b []byte
	for _, p := range parts {
		b = binary.AppendUvarint(b, uint64(len(p)))
		b = append(b, p...)
	}
	return b
}

// pageOf answers the page of rows req names, rows being every item of l in
// tx's snapshot. key is an item's position: unique, and ascending in list
// order by bytes.Compare. A cursor that does not open for l at tx's
// generation is a refused ErrCursorInvalid; a cursor sealer holding no key
// answers sealed.ErrNoKey.
func pageOf[T any](ctx context.Context, s *Service, tx Tx, l *listing, rows []T, key func(*T) []byte, req PageRequest) (Page[T], error) {
	g, err := tx.Generation(ctx)
	if err != nil {
		return Page[T]{}, err
	}
	slices.SortFunc(rows, func(a, b T) int { return bytes.Compare(key(&a), key(&b)) })
	limit := cmp.Or(req.Limit, DefaultPageLimit)
	start := 0
	if req.Cursor != "" {
		dir, pos, openErr := s.openCursor(l.purpose(g), req.Cursor)
		if openErr != nil {
			return Page[T]{}, openErr
		}
		start, _ = slices.BinarySearchFunc(rows, pos, func(row T, pos []byte) int {
			return cmp.Or(bytes.Compare(key(&row), pos), -1)
		})
		if dir == backward {
			start = max(0, start-limit)
		}
	}
	end := min(start+limit, len(rows))
	page := Page[T]{Items: slices.Clone(rows[start:end]), Offset: int64(start), Total: int64(len(rows))}
	if page.Items == nil {
		page.Items = []T{}
	}
	if start > 0 {
		if page.PrevCursor, err = s.sealCursor(l.purpose(g), backward, key(&rows[start-1])); err != nil {
			return Page[T]{}, err
		}
	}
	if end < len(rows) {
		if page.NextCursor, err = s.sealCursor(l.purpose(g), forward, key(&rows[end-1])); err != nil {
			return Page[T]{}, err
		}
	}
	return page, nil
}

// sealCursor seals a cursor reading on from pos, the key of the item
// before the next page or the last before the previous one.
func (s *Service) sealCursor(p sealed.Purpose, dir direction, pos []byte) (string, error) {
	if len(pos) > maxPosition {
		return "", errors.New("account: a list position is over 1,024 bytes")
	}
	return s.cursors.Seal(p, append([]byte{byte(dir)}, pos...), cursorAge)
}

// openCursor answers the direction and position of value sealed for p.
func (s *Service) openCursor(p sealed.Purpose, value string) (direction, []byte, error) {
	b, _, err := s.cursors.Open(p, value)
	switch {
	case errors.Is(err, sealed.ErrNoKey):
		return 0, nil, err
	case err != nil, len(b) == 0, direction(b[0]) > backward:
		return 0, nil, refuse(ErrCursorInvalid)
	}
	return direction(b[0]), b[1:], nil
}

// intKey appends n in big-endian with its sign bit flipped, so byte order
// is numeric order.
func intKey(b []byte, n int64) []byte {
	return binary.BigEndian.AppendUint64(b, uint64(n)^(1<<63)) //nolint:gosec // G115: the flip maps int64 order onto uint64 order
}

// timeKey appends t's instant, ordered as time.Time.Compare orders it.
func timeKey(b []byte, t time.Time) []byte {
	return binary.BigEndian.AppendUint32(intKey(b, t.Unix()), uint32(t.Nanosecond())) //nolint:gosec // G115: Nanosecond is 0 to 999,999,999
}
