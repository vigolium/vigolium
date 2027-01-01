package graphqlx

import "bytes"

// LooksLikeGraphQLResponse reports whether a response body is plausibly from a
// GraphQL backend: it must be JSON-shaped and carry a GraphQL envelope key
// ("data" or a spec-shaped "errors" array), not merely contain the word
// graphql. This is a necessary (not sufficient) signal — callers combine it
// with a positive probe (e.g. __typename echoed back).
func LooksLikeGraphQLResponse(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] != '{' && trimmed[0] != '[' {
		return false
	}
	return containsAny(trimmed, `"data"`, `"errors"`)
}

func containsAny(body []byte, subs ...string) bool {
	for _, s := range subs {
		if bytes.Contains(body, []byte(s)) {
			return true
		}
	}
	return false
}
