package accesswire_test

import (
	"github.com/cplieger/access"
	"github.com/cplieger/go/httpserver/v3"
)

// What httpserver.Ports.Visitor answers is what access.Config.ClientAddr asks for: the
// fields have to stay the same, in the same order.
var _ = access.ClientAddr(httpserver.Visitor{})
