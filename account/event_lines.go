package account

import (
	"context"
	"log/slog"
	"net/netip"
)

// eventLine writes the one line of the app's log about a committed event.
type eventLine func(l *slog.Logger, attrs []any)

func told(name string) eventLine {
	return func(l *slog.Logger, attrs []any) { l.Info(name, attrs...) }
}

// warned is told for what somebody should look at.
func warned(name string) eventLine {
	return func(l *slog.Logger, attrs []any) { l.Warn(name, attrs...) }
}

// logEvent writes e's line. What an API key is called stands in the security log alone,
// under log_seq.
func (s *Service) logEvent(e *LogEntry) {
	ev := &e.Event
	line := lineOf(ev.Kind)
	if line == nil {
		return
	}
	var attrs []any
	add := func(key string, value any, known bool) {
		if known {
			attrs = append(attrs, key, value)
		}
	}
	add("user_id", ev.UserID, ev.UserID != 0)
	add("username", e.Username, e.Username != "")
	other := ev.Actor.UserID != 0 && ev.Actor.UserID != ev.UserID
	add("by_user_id", ev.Actor.UserID, other)
	add("by_username", e.ActorUsername, other && e.ActorUsername != "")
	add("by_api_key_id", ev.Actor.KeyID, ev.Actor.KeyID != 0)
	add("channel", ev.Actor.OutOfBand, ev.Actor.OutOfBand != "")
	add("client_ip", e.IP.String(), e.IP.IsValid())
	add("method", ev.Method, ev.Method != "")
	add("api_key_id", ev.KeyID, ev.KeyID != 0)
	add("new_browser", true, ev.NewBrowser)
	add("sessions_ended", len(ev.SessionIDs), len(ev.SessionIDs) > 0 && ev.Kind != EventSignedIn && ev.Kind != EventSteppedUp)
	add("mode", ev.SSOMode, ev.Kind == EventSSOModeChanged)
	add("reason", e.Detail, e.Detail != "")
	add("log_seq", ev.Seq, ev.Seq != 0)
	line(s.logger(), attrs)
}

// unloggedEntries are events the security log does not hold, as committed takes them, with
// the names their people have now. Where those cannot be read a line goes without.
func (s *Service) unloggedEntries(ctx context.Context, events []Event, ip netip.Addr) []LogEntry {
	if len(events) == 0 {
		return nil
	}
	out := make([]LogEntry, len(events))
	for i := range events {
		out[i] = LogEntry{IP: ip, Event: events[i]}
	}
	_ = s.store.View(ctx, func(tx Tx) error {
		for i := range out {
			u, found, err := tx.UserByID(ctx, out[i].Event.UserID)
			if err != nil {
				return err
			}
			if found {
				out[i].Username = u.Username
			}
		}
		return nil
	})
	return out
}

func lineOf(k EventKind) eventLine {
	for i := range eventKinds {
		if eventKinds[i].kind == k {
			return eventKinds[i].line
		}
	}
	return nil
}
