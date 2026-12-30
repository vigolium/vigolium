package crawler

import (
	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/state"
)

// Backtracker handles navigation back to states with pending actions.
type Backtracker struct {
	graph *state.Graph
}

// NewBacktracker creates a new backtracker.
func NewBacktracker(g *state.Graph) *Backtracker {
	return &Backtracker{graph: g}
}

// FindPathToState finds the shortest path from current state to target.
func (b *Backtracker) FindPathToState(currentID, targetID string) []*action.Eventable {
	return b.graph.ShortestPath(currentID, targetID)
}

// GetPathToIndex returns the path from current state back to index.
func (b *Backtracker) GetPathToIndex(currentID string) []*action.Eventable {
	indexState := b.graph.GetIndexState()
	if indexState == nil {
		return nil
	}

	return b.graph.ShortestPath(currentID, indexState.ID)
}
