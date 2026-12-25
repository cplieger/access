package door_test

import (
	"context"
	"strconv"

	"github.com/cplieger/access/door"
)

type (
	contextT   = context.Context
	personEdit = door.PersonEdit
)

func itoa(id int64) string { return strconv.FormatInt(id, 10) }
