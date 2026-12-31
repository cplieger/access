package accessadmin

import (
	"context"
	"log/slog"

	"github.com/cplieger/access/account"
)

// LogSetup writes one line while nobody has set the app up: where to open it, and the
// command that prints the code the setup may ask for. Call it at each start, once your
// ports are open. address is where people open the app, or in words how to find it;
// program is what somebody types before " admin", such as "docker exec notes /notes".
// A store that cannot be read is said elsewhere, and leaves the line out. A nil logger
// is slog.Default().
func LogSetup(ctx context.Context, logger *slog.Logger, accounts *account.Service, program, address string) {
	st, err := accounts.State(ctx, account.Client{})
	if err != nil || !st.SetupRequired {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.InfoContext(ctx, "access.setup.open", "address", address, "command", program+" admin "+setupToken,
		"detail", "nobody has an account yet: open the address and make the first one; if the page asks for a code, the command prints it")
}
