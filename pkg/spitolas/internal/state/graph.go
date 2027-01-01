package state

import (
	"container/heap"
	"sync"

	"go.uber.org/zap"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
)

// Graph represents the state-flow graph.
type Graph struct {
	mu sync.RWMutex

	states     map[string]*State              // ID -> State
	edges      map[string][]*action.Eventable // sourceID -> outgoing edges
	inEdges    map[string][]*action.Eventable // targetID -> incoming edges
	stateOrder []string                       // Discovery order
	indexState *State                         // Initial state

	// structIndex buckets state IDs by URL template + top SimHash bits for
	// structural clone detection.
	structIndex map[string][]string
	// structClones counts captured states folded into an existing one.
	structClones int
}

// NewGraph creates a new state graph.
func NewGraph() *Graph {
	return &Graph{
		states:     make(map[string]*State),
		edges:      make(map[string][]*action.Eventable),
		inEdges:    make(map[string][]*action.Eventable),
		stateOrder: make([]string, 0),
	}
}

// AddState adds a state to the graph.
// Returns true if state was added, false if it already exists.
func (g *Graph) AddState(s *State) bool {
	_, added := g.PutIfAbsent(s)
	return added
}

// PutIfAbsent inserts s unless a state with the same ID (the hash of its
// stripped DOM) is already present, and returns the canonical state for that
// ID: s itself when it was added, otherwise a copy of the state already in the
// graph (the same copy GetState hands out). Check and insert happen under one
// write lock, so two tabs that capture the same DOM at once get one state and
// agree on which one it is — a separate HasState/AddState or AddState/GetState
// pair could interleave with another tab's insert.
func (g *Graph) PutIfAbsent(s *State) (*State, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if existing, exists := g.states[s.ID]; exists {
		zap.L().Debug("State already exists in graph", zap.String("state_id", s.ID))
		return existing.Clone(), false
	}
	// A structural clone (same URL template, SimHash within structMaxHamming)
	// is the existing state with different content, not a new state to
	// explore. The index state is always kept.
	if !s.IsIndex() && s.StructID != 0 {
		key := structBucket(s.URL, s.StructID)
		for _, id := range g.structIndex[key] {
			if existing, ok := g.states[id]; ok && StructHamming(existing.StructID, s.StructID) <= structMaxHamming {
				g.structClones++
				zap.L().Debug("State is a structural clone", zap.String("state_id", s.ID), zap.String("clone_of", id))
				return existing.Clone(), false
			}
		}
		if g.structIndex == nil {
			g.structIndex = make(map[string][]string)
		}
		g.structIndex[key] = append(g.structIndex[key], s.ID)
	}

	g.states[s.ID] = s
	g.stateOrder = append(g.stateOrder, s.ID)

	if s.IsIndex() {
		g.indexState = s
	}

	zap.L().Debug("State added to graph",
		zap.String("state_id", s.ID),
		zap.String("state_name", s.Name),
		zap.Int("total_states", len(g.states)))

	return s, true
}

// AddEdge adds an Eventable edge between two states.
// Only adds if no equivalent edge exists (based on Eventable.equals()).
// Returns the edge (existing or new).
func (g *Graph) AddEdge(sourceID, targetID string, eventable *action.Eventable) *action.Eventable {
	g.mu.Lock()
	defer g.mu.Unlock()

	// Set source/target on the eventable
	eventable.SourceStateID = sourceID
	eventable.TargetStateID = targetID

	// Check for existing equivalent edge
	for _, edge := range g.edges[sourceID] {
		if edge.TargetStateID == targetID && edge.Equals(eventable) {
			// Set ID to -1 on duplicate edge — checked in inspectNewDom to fix the crawlPath.
			eventable.ID = -1
			zap.L().Debug("Edge already exists (marked ID=-1)",
				zap.String("source", sourceID),
				zap.String("target", targetID))
			return edge
		}
	}

	g.edges[sourceID] = append(g.edges[sourceID], eventable)
	g.inEdges[targetID] = append(g.inEdges[targetID], eventable)

	zap.L().Debug("Edge added to graph",
		zap.Int64("eventable_id", eventable.ID),
		zap.String("source", sourceID),
		zap.String("target", targetID))

	return eventable
}

// GetState returns a state by ID.
func (g *Graph) GetState(id string) (*State, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	s, ok := g.states[id]
	if !ok {
		return nil, false
	}
	return s.Clone(), true
}

// GetIndexState returns the index (initial) state.
func (g *Graph) GetIndexState() *State {
	g.mu.RLock()
	defer g.mu.RUnlock()

	if g.indexState == nil {
		return nil
	}
	return g.indexState.Clone()
}

// FindStateByDOM finds a state by its stripped DOM.
func (g *Graph) FindStateByDOM(strippedDOM string) *State {
	g.mu.RLock()
	defer g.mu.RUnlock()

	// Generate the expected ID
	target := New("", "", strippedDOM, 0)

	if s, ok := g.states[target.ID]; ok {
		return s.Clone()
	}
	return nil
}

// StateCount returns the number of states.
func (g *Graph) StateCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()

	return len(g.states)
}

// EdgeCount returns the number of edges.
func (g *Graph) EdgeCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()

	count := 0
	for _, edges := range g.edges {
		count += len(edges)
	}
	return count
}

// AllStates returns all states in discovery order.
func (g *Graph) AllStates() []*State {
	g.mu.RLock()
	defer g.mu.RUnlock()

	states := make([]*State, 0, len(g.stateOrder))
	for _, id := range g.stateOrder {
		if s, ok := g.states[id]; ok {
			states = append(states, s.Clone())
		}
	}
	return states
}

// AllEdges returns all edges.
func (g *Graph) AllEdges() []*action.Eventable {
	g.mu.RLock()
	defer g.mu.RUnlock()

	edges := make([]*action.Eventable, 0)
	for _, edgeList := range g.edges {
		edges = append(edges, edgeList...)
	}
	return edges
}

// OutgoingEdges returns outgoing edges from a state.
func (g *Graph) OutgoingEdges(stateID string) []*action.Eventable {
	g.mu.RLock()
	defer g.mu.RUnlock()

	src := g.edges[stateID]
	if len(src) == 0 {
		return nil
	}
	result := make([]*action.Eventable, len(src))
	copy(result, src)
	return result
}

// IncomingEdges returns incoming edges to a state.
func (g *Graph) IncomingEdges(stateID string) []*action.Eventable {
	g.mu.RLock()
	defer g.mu.RUnlock()

	src := g.inEdges[stateID]
	if len(src) == 0 {
		return nil
	}
	result := make([]*action.Eventable, len(src))
	copy(result, src)
	return result
}

// HasState checks if a state exists.
func (g *Graph) HasState(id string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()

	_, ok := g.states[id]
	return ok
}

// ShortestPath finds the shortest path between two states using Dijkstra.
// Returns nil if no path exists.
func (g *Graph) ShortestPath(sourceID, targetID string) []*action.Eventable {
	g.mu.RLock()
	defer g.mu.RUnlock()

	if sourceID == targetID {
		return []*action.Eventable{}
	}

	// Dijkstra's algorithm
	dist := make(map[string]int)
	prev := make(map[string]*action.Eventable)

	for id := range g.states {
		dist[id] = int(^uint(0) >> 1) // Max int
	}
	dist[sourceID] = 0

	// Priority queue
	pq := &priorityQueue{}
	heap.Init(pq)
	heap.Push(pq, &pqItem{stateID: sourceID, distance: 0})

	for pq.Len() > 0 {
		item := heap.Pop(pq).(*pqItem)
		current := item.stateID

		if current == targetID {
			break
		}

		if item.distance > dist[current] {
			continue
		}

		for _, edge := range g.edges[current] {
			newDist := dist[current] + 1
			if newDist < dist[edge.TargetStateID] {
				dist[edge.TargetStateID] = newDist
				prev[edge.TargetStateID] = edge
				heap.Push(pq, &pqItem{stateID: edge.TargetStateID, distance: newDist})
			}
		}
	}

	// Reconstruct path
	if _, ok := prev[targetID]; !ok && sourceID != targetID {
		return nil // No path
	}

	path := make([]*action.Eventable, 0)
	current := targetID
	for current != sourceID {
		edge := prev[current]
		if edge == nil {
			break
		}
		path = append([]*action.Eventable{edge}, path...)
		current = edge.SourceStateID
	}

	return path
}

// GetNeighbors returns states reachable from the given state (deduplicated).
func (g *Graph) GetNeighbors(stateID string) []*State {
	g.mu.RLock()
	defer g.mu.RUnlock()

	seen := make(map[string]bool)
	neighbors := make([]*State, 0)
	for _, edge := range g.edges[stateID] {
		if seen[edge.TargetStateID] {
			continue
		}
		if s, ok := g.states[edge.TargetStateID]; ok {
			seen[edge.TargetStateID] = true
			neighbors = append(neighbors, s.Clone())
		}
	}
	return neighbors
}

// GetParents returns states that can reach the given state.
func (g *Graph) GetParents(stateID string) []*State {
	g.mu.RLock()
	defer g.mu.RUnlock()

	parents := make([]*State, 0)
	for _, edge := range g.inEdges[stateID] {
		if s, ok := g.states[edge.SourceStateID]; ok {
			parents = append(parents, s.Clone())
		}
	}
	return parents
}

// Priority queue implementation for Dijkstra

type pqItem struct {
	stateID  string
	distance int
	index    int
}

type priorityQueue []*pqItem

func (pq priorityQueue) Len() int { return len(pq) }

func (pq priorityQueue) Less(i, j int) bool {
	return pq[i].distance < pq[j].distance
}

func (pq priorityQueue) Swap(i, j int) {
	pq[i], pq[j] = pq[j], pq[i]
	pq[i].index = i
	pq[j].index = j
}

func (pq *priorityQueue) Push(x interface{}) {
	n := len(*pq)
	item := x.(*pqItem)
	item.index = n
	*pq = append(*pq, item)
}

func (pq *priorityQueue) Pop() interface{} {
	old := *pq
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*pq = old[0 : n-1]
	return item
}

// Helper types and functions for K-shortest paths

// StructClones is how many captured states were folded into an existing state
// as structural clones.
func (g *Graph) StructClones() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.structClones
}
