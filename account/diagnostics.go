package account

import (
	"fmt"
	"runtime"
)

// panicAttrs are the log attributes of a panic v recovered by the deferred
// call that calls it: v's type and the function names on the panicking
// stack, never v itself or a frame's arguments, which hold the app's data.
func panicAttrs(v any) []any {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	var names []string
	for {
		f, more := frames.Next()
		names = append(names, f.Function)
		if !more {
			return []any{"panic_type", fmt.Sprintf("%T", v), "frames", names}
		}
	}
}
