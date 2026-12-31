package accesswire

import (
	"context"
	"fmt"
	"time"

	"github.com/cplieger/access/account"
	"github.com/cplieger/go/health/v2"
)

const (
	conditionSilent = "login_service_silent"
	conditionDenied = "login_service_not_asked"
	factPeople      = "people_count"
	factEnds        = "signed_out_at"

	// silentShown is how long the login service says nothing about somebody
	// before an admin hears of it, which leaves them four days to repair it.
	silentShown = 3 * 24 * time.Hour
	silentEnds  = 7 * 24 * time.Hour
)

// ConditionCodes returns the condition codes that Conditions raises, a fresh value
// per call, for an app to append to its own list.
func ConditionCodes() health.Codes {
	return health.Codes{
		{
			Name: conditionSilent, Level: health.LevelWarning,
			Facts: []health.FactSpec{
				{Name: factPeople, Kind: health.FactNumber, Meaning: "How many people it has said nothing about for three days or longer."},
				{Name: factEnds, Kind: health.FactInstant, Meaning: "When the last sign-in of the first of them ends and their API keys rest."},
			},
			Meaning: "The login service has not said for three days whether people are still there. After a week they are signed out, until they sign in again.",
		},
		{
			Name: conditionDenied, Level: health.LevelWarning,
			Meaning: "The login service does not let this app ask whether people are still there, so they sign in through it again once a week.",
		},
	}
}

// Conditions are what an admin has to know about the app's sign-in now, to be read
// each time the app builds its status. It writes nothing. An error says that nobody can
// tell now: give health.LastKnown the names of [ConditionCodes] as unknown then, so that
// each stays as it was, and go on with the app's other conditions.
func Conditions(ctx context.Context, accounts *account.Service) ([]health.Condition, error) {
	out := []health.Condition{}
	silence, err := accounts.ProviderSilence(ctx, silentShown)
	if err != nil {
		return nil, fmt.Errorf("accesswire: Conditions: %w", err)
	}
	if silence.People > 0 {
		c := health.Condition{Code: conditionSilent, Level: health.LevelWarning, Since: silence.Since.UTC().Truncate(time.Second)}
		c.Facts.SetNumber(factPeople, float64(silence.People))
		c.Facts.SetInstant(factEnds, silence.Since.Add(silentEnds))
		out = append(out, c)
	}
	if !silence.Denied.IsZero() {
		out = append(out, health.Condition{Code: conditionDenied, Level: health.LevelWarning, Since: silence.Denied.UTC().Truncate(time.Second)})
	}
	return out, nil
}
