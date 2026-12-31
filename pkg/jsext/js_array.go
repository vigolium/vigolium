package jsext

import (
	"strconv"

	"github.com/grafana/sobek"
)

// jsArrayLen returns the length of an array-like object, 0 when it has none.
// Object.Get returns a Go nil for a missing property, so reading .length off
// whatever a script passed must go through here.
func jsArrayLen(arr *sobek.Object) int {
	n := arr.Get("length")
	if n == nil {
		return 0
	}
	return int(n.ToInteger())
}

// jsArrayItem returns element i, or undefined for a hole (see jsArrayLen).
// Calling ToObject on that undefined raises a JS TypeError.
func jsArrayItem(arr *sobek.Object, i int) sobek.Value {
	if v := arr.Get(strconv.Itoa(i)); v != nil {
		return v
	}
	return sobek.Undefined()
}
