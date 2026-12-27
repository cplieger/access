package account

import (
	"context"
)

// AdminRelinkOIDC is AdminUnlinkOIDC then IssueAdminCode on userID in one
// Update, for an out-of-band actor only (out_of_band_only before any store
// call), under both their Policies, so a refusal of either writes nothing;
// an unlinked user is ErrNotFound. It replaces a link that is the
// account's only method, since the code it issues is the way back in. The
// unlink ends every session, and the output lists them as cleared. The
// issue sees the unlinked row (a link code under SSOOnly for a non-owner)
// and refuses as IssueAdminCode does.
func (s *Service) AdminRelinkOIDC(ctx context.Context, a Actor, userID int64, in AdminCodeOptions) (IssuedAdminCode, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	return s.issueAdminCode(ctx, a, userID, &codeIssue{opts: in, relink: true})
}
