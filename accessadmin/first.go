package accessadmin

import (
	"context"
	"log/slog"

	"github.com/cplieger/access/account"
)

// LogSetup writes one line while nobody has set the app up: where to open it, and the
// command that prints the code the setup may ask for. Call it at each start, once the
// accounts are open. address is the origin people open the app by, such as
// https://notes.example.org, or in words how to find it, and is logged as it stands.
// program is what somebody types before " admin", such as "docker exec notes /notes".
// Nil accounts, and a store that cannot be read, are said elsewhere and leave the line
// out. A nil logger is slog.Default().
func LogSetup(ctx context.Context, logger *slog.Logger, accounts *account.Service, program, address string) {
	if accounts == nil {
		return
	}
	st, err := accounts.State(ctx, account.Client{})
	if err != nil || !st.SetupRequired {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	detail := "nobody has an account yet: open the address and make the first one; if the page asks for a code, the command prints it"
	if st.Restored {
		detail = "a backup is back, and nobody can sign in yet: open the address and set the app up with your own address from the backup, which makes you that person again; if the page asks for a code, the command prints it"
	}
	logger.InfoContext(ctx, "access.setup.open", "address", address, "command", program+" admin "+setupToken, "detail", detail)
}
