// Package engine owns olium's multi-turn agent loop: it orchestrates the
// provider, tool registry, conversation history, and event fan-out. TUI
// and headless runners are thin consumers.
package engine

// Role enumerates conversation roles.
type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)
