package account

import (
	"context"
	"sync/atomic"
)

// maxChangeTagBytes bounds a change tag.
const maxChangeTagBytes = 64

// ChangeRecord answers which change the operations run under its context
// committed.
type ChangeRecord struct {
	tag string
	id  atomic.Uint64
}

// ID answers the Change of the last change an operation run under the
// record's context committed, once that operation has returned; 0 for none.
// AppendLog's entry is the app's own change and is not recorded: its
// returned entry carries its Change. Safe for concurrent use.
func (r *ChangeRecord) ID() uint64 { return r.id.Load() }

// ChangeTagError is TrackChange's refusal of a tag that is not at most 64
// bytes of [a-z0-9_].
type ChangeTagError struct{}

func (*ChangeTagError) Error() string {
	return "account: invalid change tag: want at most 64 bytes of [a-z0-9_]"
}

type changeKey struct{}

// TrackChange returns a context under which every change an account
// operation commits writes tag on its leading entry ([LogEntry].Tag), with
// the record of those changes. An empty tag writes none. A malformed tag is
// a *ChangeTagError with ctx returned unchanged and a nil record. access
// reads, shows and checks the tag only for its shape.
func TrackChange(ctx context.Context, tag string) (context.Context, *ChangeRecord, error) {
	if !validChangeTag(tag) {
		return ctx, nil, &ChangeTagError{}
	}
	rec := &ChangeRecord{tag: tag}
	return context.WithValue(ctx, changeKey{}, rec), rec, nil
}

func validChangeTag(tag string) bool {
	if len(tag) > maxChangeTagBytes {
		return false
	}
	for i := range len(tag) {
		if c := tag[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// changeRecordOf is ctx's ChangeRecord; nil for none.
func changeRecordOf(ctx context.Context) *ChangeRecord {
	rec, _ := ctx.Value(changeKey{}).(*ChangeRecord)
	return rec
}

// changeTagOf is ctx's change tag; empty for none.
func changeTagOf(ctx context.Context) string {
	if rec := changeRecordOf(ctx); rec != nil {
		return rec.tag
	}
	return ""
}
