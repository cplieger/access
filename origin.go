package access

import "fmt"

// OriginRejection names why a relying party will not conduct a passkey ceremony
// at an origin.
type OriginRejection string

// The policy-stage rejections: the relying party's host rule refuses the
// origin.
const (
	OriginRejectNoOrigin       OriginRejection = "no_origin"
	OriginRejectInsecureScheme OriginRejection = "insecure_scheme"
	OriginRejectIPHost         OriginRejection = "ip_host"
	OriginRejectHostNotCovered OriginRejection = "host_not_covered"
)

// OriginRejectNotAllowlisted is the list-stage rejection: the host rule
// accepted the origin, and it is not one of the relying party's accepted
// origins, by default its own exact origin.
const OriginRejectNotAllowlisted OriginRejection = "not_allowlisted"

// OriginRejections returns every OriginRejection: the policy stage, then the list
// stage.
func OriginRejections() []OriginRejection {
	return []OriginRejection{
		OriginRejectNoOrigin, OriginRejectInsecureScheme, OriginRejectIPHost, OriginRejectHostNotCovered,
		OriginRejectNotAllowlisted,
	}
}

// OriginError reports an origin a relying party will not conduct a passkey
// ceremony at. Matchable with errors.As as the pointer form. Error's message is
// diagnostic and never quotes Origin, which a request can fill with anything; a
// consumer composes its own user-facing sentence from Reason, because only the
// consumer knows what it calls the setting that holds the relying-party ID.
type OriginError struct {
	Origin string // the refused origin, in canonical form
	RPID   string // the relying party that refused it
	Reason OriginRejection
}

func (e *OriginError) Error() string {
	return fmt.Sprintf("access: the origin cannot conduct a ceremony for relying party %q: %s", e.RPID, e.Reason.clause())
}

func (r OriginRejection) clause() string {
	switch r {
	case OriginRejectNoOrigin:
		return "no origin was presented"
	case OriginRejectInsecureScheme:
		return "the scheme must be https unless the host is localhost"
	case OriginRejectIPHost:
		return "the host is an IP address, and an IP address can never be a relying-party ID"
	case OriginRejectHostNotCovered:
		return "the host is not the relying-party ID or a subdomain of it"
	case OriginRejectNotAllowlisted:
		return "the relying party accepts only its listed origins, by default its own exact origin, and this is not one of them"
	default:
		return string(r)
	}
}
