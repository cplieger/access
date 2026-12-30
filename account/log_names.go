package account

import (
	"context"
	"slices"
)

// LogName is what one user on a page of the log was called, up to and including
// the entry Until. With an Until of 0 it is their name now, or a deleted user's
// last one.
type LogName struct {
	Name   string
	UserID int64
	Until  uint64
}

// Username is what the user whose ID is userID was called at the entry seq,
// empty for nobody and for a deleted user whose last name the log no longer
// holds.
func (p *LogPage) Username(userID int64, seq uint64) string {
	i := slices.IndexFunc(p.Names, func(n LogName) bool {
		return n.UserID == userID && (n.Until == 0 || seq <= n.Until)
	})
	if i < 0 {
		return ""
	}
	return p.Names[i].Name
}

// logNamesIn are the names of everybody entries are about or made by, each
// user's in order.
func logNamesIn(ctx context.Context, tx Tx, entries []LogEntry) ([]LogName, error) {
	ids := make([]int64, 0, 2*len(entries))
	for i := range entries {
		ids = append(ids, entries[i].Event.UserID, entries[i].Event.Actor.UserID)
	}
	slices.Sort(ids)
	names := []LogName{}
	for _, id := range slices.Compact(ids) {
		if id == 0 {
			continue
		}
		own, err := userNamesIn(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		names = append(names, own...)
	}
	return names, nil
}

func userNamesIn(ctx context.Context, tx Tx, userID int64) ([]LogName, error) {
	ended, err := tx.ListLog(ctx, LogRange{UserID: userID, Named: true, Limit: MaxLogPage})
	if err != nil {
		return nil, err
	}
	names := make([]LogName, 0, len(ended)+1)
	for i := range ended {
		names = append(names, LogName{UserID: userID, Name: ended[i].FormerName, Until: ended[i].Event.Seq})
	}
	u, found, err := tx.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if found {
		names = append(names, LogName{UserID: userID, Name: u.Username})
	} else if len(names) > 0 {
		names[len(names)-1].Until = 0 // what their deletion ended with them stands behind it
	}
	return names, nil
}
