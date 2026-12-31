package jsext

// EvalResult holds the output of an evaluated script.
type EvalResult struct {
	Value string // JSON-stringified return value ("" if undefined/null)
	Error error
}
