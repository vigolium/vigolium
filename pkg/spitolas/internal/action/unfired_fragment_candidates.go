// Package action provides web crawling action types and handling.
package action

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"
)

// stateQueue is an unbounded blocking queue for state IDs.
type stateQueue struct {
	mu    sync.Mutex
	cond  *sync.Cond
	items []string
}

func newStateQueue() *stateQueue {
	q := &stateQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// Add appends a state ID to the queue and signals one waiter.
func (q *stateQueue) Add(stateID string) {
	q.mu.Lock()
	q.items = append(q.items, stateID)
	q.mu.Unlock()
	q.cond.Signal()
}

// RemoveAll removes all occurrences of stateID from the queue.
// Returns the number of items removed.
func (q *stateQueue) RemoveAll(stateID string) int {
	q.mu.Lock()
	defer q.mu.Unlock()

	removed := 0
	filtered := make([]string, 0, len(q.items))
	for _, id := range q.items {
		if id == stateID {
			removed++
		} else {
			filtered = append(filtered, id)
		}
	}
	q.items = filtered
	return removed
}

// Snapshot returns a copy of all items currently in the queue.
func (q *stateQueue) Snapshot() []string {
	q.mu.Lock()
	defer q.mu.Unlock()

	result := make([]string, len(q.items))
	copy(result, q.items)
	return result
}

// DefaultMaxRepeat is the default maximum times an explored action can be repeated.
const DefaultMaxRepeat = 2

// FragmentPrioritizer interface for fragment-based prioritization.
// This is used to avoid import cycle with fragment package.
type FragmentPrioritizer interface {
	// CalculateCandidateInfluence calculates the influence score for a candidate element.
	CalculateCandidateInfluence(element *CandidateElement) float64

	// CalculateDuplicationFactor calculates the duplication factor for a candidate element.
	CalculateDuplicationFactor(element *CandidateElement, stateID string) float64

	// GetClosestUnexploredState returns the closest state with unexplored actions.
	// Returns empty string if no unexplored states found.
	GetClosestUnexploredState(currentStateID string, onURLSet map[string]bool, statesWithCandidates []string, applyNonSelAdvantage bool) string

	// SetAccess sets access for the state's root fragment.
	SetAccess(stateID string)

	// SeenState marks a state as seen for prioritization.
	SeenState(stateID string)
}

// StateProvider interface to get state information.
// This is used to avoid import cycle with state package.
type StateProvider interface {
	// GetByID returns a state by its ID.
	GetByID(id string) interface{}

	// GetOutgoingStates returns IDs of states connected via outgoing edges.
	GetOutgoingStates(stateID string) []string

	// HasNearDuplicate returns true if a state has a near-duplicate.
	HasNearDuplicate(stateID string) bool
}

// MABPolicy interface for Multi-Armed Bandit action selection.
// This is used to avoid import cycle with mab package.
type MABPolicy interface {
	// AddState adds a new state to the policy.
	AddState(stateID string)

	// AddAction adds a new action to a state.
	AddAction(stateID, actionID string)

	// RemoveAction removes an executed action from a state (for click-once semantics).
	RemoveAction(stateID, actionID string)

	// GetProbability returns the probability for an action in a state.
	GetProbability(stateID, actionID string) float64

	// SelectAction selects an action based on probabilities.
	SelectAction(stateID string, availableActionIDs []string) string
}

// UnfiredFragmentCandidates contains all CandidateCrawlActions that still have to be fired.
type UnfiredFragmentCandidates struct {
	mu sync.RWMutex

	// Main cache: stateID -> list of unfired actions.
	cache map[string][]*CandidateCrawlAction

	// Unbounded blocking queue for state IDs with pending actions.
	statesWithCandidates *stateQueue

	// Unreachable cache: actions that were purged but can be restored.
	unreachableCache map[string][]*CandidateCrawlAction

	// Form input caching.
	inputMap map[int64][]*FormInput

	// Actions to skip inputs for (by action).
	skipInputs map[*CandidateCrawlAction]bool

	// Eventables to skip inputs for (by eventable ID).
	skipInputsForPath map[int64]bool

	// Configuration.
	skipExploredActions bool

	maxRepeat int

	applyNonSelAdvantage bool

	restoreConnectedEdges bool

	unexploredStates bool

	// Consumer state tracking.
	runningConsumers int32
	pendingStates    int32

	// State flow graph provider for state lookups.
	stateProvider StateProvider

	// Metrics counters.
	crawlerLostCount    int64
	unfiredActionsCount int64

	// Lock for consumer state.
	consumersLock sync.RWMutex

	// Closed flag.
	closed bool

	// MAB policy for adaptive action selection (MAK strategy).
	mabPolicy MABPolicy

	// claimed holds the states handed to a consumer by PollStateByPriority or
	// AwaitState and not yet released by TaskDone. A claimed state is never
	// handed to a second consumer, so two tabs never start crawling the same
	// state's actions at once. active is len(claimed): the number of consumers
	// that are crawling and may still add states.
	//
	// stateReady is signalled (on mu) whenever a state becomes pollable, a
	// claim is released, the queue is closed or a waiter's context ends. An
	// AwaitState caller waits on it, so the Crawljax termination rule — the
	// queue is empty AND no consumer is active — is checked under the same
	// lock every change is made under and no wake-up can be lost.
	claimed    map[string]bool
	active     atomic.Int32
	stateReady *sync.Cond
}

// UnfiredFragmentCandidatesConfig holds configuration for UnfiredFragmentCandidates.
type UnfiredFragmentCandidatesConfig struct {
	MaxRepeat             int
	SkipExploredActions   bool
	ApplyNonSelAdvantage  bool
	RestoreConnectedEdges bool
}

// DefaultUnfiredFragmentCandidatesConfig returns default configuration.
func DefaultUnfiredFragmentCandidatesConfig() *UnfiredFragmentCandidatesConfig {
	return &UnfiredFragmentCandidatesConfig{
		MaxRepeat:             DefaultMaxRepeat,
		SkipExploredActions:   true,
		ApplyNonSelAdvantage:  false,
		RestoreConnectedEdges: false,
	}
}

// NewUnfiredFragmentCandidates creates a new UnfiredFragmentCandidates.
func NewUnfiredFragmentCandidates(config *UnfiredFragmentCandidatesConfig, stateProvider StateProvider) *UnfiredFragmentCandidates {
	if config == nil {
		config = DefaultUnfiredFragmentCandidatesConfig()
	}

	u := &UnfiredFragmentCandidates{
		cache:                 make(map[string][]*CandidateCrawlAction),
		statesWithCandidates:  newStateQueue(),
		unreachableCache:      make(map[string][]*CandidateCrawlAction),
		inputMap:              make(map[int64][]*FormInput),
		skipInputs:            make(map[*CandidateCrawlAction]bool),
		skipInputsForPath:     make(map[int64]bool),
		skipExploredActions:   config.SkipExploredActions,
		maxRepeat:             config.MaxRepeat,
		applyNonSelAdvantage:  config.ApplyNonSelAdvantage,
		restoreConnectedEdges: config.RestoreConnectedEdges,
		unexploredStates:      true,
		stateProvider:         stateProvider,
		claimed:               make(map[string]bool),
	}
	u.stateReady = sync.NewCond(&u.mu)
	return u
}

// PollActionOrNullSimple polls action without prioritization (FIFO).
func (u *UnfiredFragmentCandidates) PollActionOrNullSimple(stateID string) *CandidateCrawlAction {
	u.mu.Lock()
	defer u.mu.Unlock()

	zap.L().Debug("Polling action for state (simple)", zap.String("state_id", stateID))

	queue := u.cache[stateID]
	if len(queue) == 0 {
		return nil
	}

	// FIFO - take first action
	action := queue[0]
	u.cache[stateID] = queue[1:]

	// Check if queue is empty
	if len(u.cache[stateID]) == 0 {
		zap.L().Debug("All actions polled for state", zap.String("state_id", stateID))
		delete(u.cache, stateID)
		u.removeStateFromQueueLocked(stateID)
	}

	return action
}

// removeStateFromQueueLocked removes ALL occurrences of a state from the queue.
// Must be called with lock held.
//
//	while(statesWithCandidates.remove(id)) { pendingStates--; }
func (u *UnfiredFragmentCandidates) removeStateFromQueueLocked(stateID string) {
	removed := u.statesWithCandidates.RemoveAll(stateID)
	if removed > 0 {
		atomic.AddInt32(&u.pendingStates, -int32(removed))
		zap.L().Debug("Removed state from queue",
			zap.String("state_id", stateID),
			zap.Int("removed_count", removed),
			zap.Int32("pending_states", atomic.LoadInt32(&u.pendingStates)))
	}
}

// RediscoveredState handles a rediscovered state (public API).
// Called from Crawler.inspectNewState() when a clone state is detected.
func (u *UnfiredFragmentCandidates) RediscoveredState(stateID string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rediscoveredStateLocked(stateID)
}

// rediscoveredStateLocked handles a rediscovered state.
// Must be called with lock held.
func (u *UnfiredFragmentCandidates) rediscoveredStateLocked(stateID string) {
	u.restoreStateLocked(stateID)

	if u.restoreConnectedEdges && u.stateProvider != nil {
		connectedStates := u.stateProvider.GetOutgoingStates(stateID)
		for _, connectedID := range connectedStates {
			zap.L().Debug("Restoring connected state",
				zap.String("connected", connectedID),
				zap.String("rediscovered", stateID))
			u.restoreStateLocked(connectedID)
		}
	}
}

// restoreStateLocked restores a state from unreachable cache.
// Must be called with lock held.
func (u *UnfiredFragmentCandidates) restoreStateLocked(stateID string) {
	removed, ok := u.unreachableCache[stateID]
	if !ok || len(removed) == 0 {
		return
	}

	zap.L().Debug("Restoring state from unreachable cache",
		zap.String("state_id", stateID),
		zap.Int("actions", len(removed)))

	// Add back to cache
	u.cache[stateID] = append(u.cache[stateID], removed...)
	atomic.AddInt64(&u.unfiredActionsCount, -int64(len(removed)))
	delete(u.unreachableCache, stateID)

	// Check if state has unexplored actions
	hasUnexplored := false
	for _, action := range u.cache[stateID] {
		if !action.GetCandidateElement().WasExplored() {
			hasUnexplored = true
			break
		}
	}

	if hasUnexplored && !u.unexploredStates {
		zap.L().Debug("Unexplored states available again", zap.String("state_id", stateID))
		u.unexploredStates = true
	}

	// Signal state has candidates
	u.addPendingStateLocked(stateID)
}

// addPendingStateLocked adds a state to the pending queue.
// Must be called with lock held.
// Uses unbounded queue — never drops states.
func (u *UnfiredFragmentCandidates) addPendingStateLocked(stateID string) {
	atomic.AddInt32(&u.pendingStates, 1)
	u.statesWithCandidates.Add(stateID)
	// Wake every AwaitState waiter: the state may be unclaimed and pollable.
	u.stateReady.Broadcast()
	zap.L().Debug("Added state to queue",
		zap.String("state_id", stateID),
		zap.Int32("pending_states", atomic.LoadInt32(&u.pendingStates)))
}

// AddActions adds candidate elements for a state.
func (u *UnfiredFragmentCandidates) AddActions(candidates []*CandidateElement, stateID string) {
	if len(candidates) == 0 {
		zap.L().Debug("Received empty candidates list, ignoring")
		return
	}

	actions := make([]*CandidateCrawlAction, len(candidates))
	for i, candidate := range candidates {
		actions[i] = NewCandidateCrawlAction(candidate, candidate.GetEventType())
	}

	u.AddCrawlActions(actions, stateID)
}

// AddCrawlActions adds crawl actions for a state.
func (u *UnfiredFragmentCandidates) AddCrawlActions(actions []*CandidateCrawlAction, stateID string) {
	if len(actions) == 0 {
		zap.L().Debug("Received empty actions list, ignoring")
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	zap.L().Debug("Adding crawl actions",
		zap.Int("count", len(actions)),
		zap.String("state_id", stateID))

	if existing, ok := u.cache[stateID]; ok {
		u.cache[stateID] = append(existing, actions...)
	} else {
		u.cache[stateID] = actions
	}

	u.addPendingStateLocked(stateID)
}

// ReAddAction re-adds a single action back to the queue for retry.
//
//	boolean added = candidateActionCache.disableInputsForAction(action);
//	if (added) {
//	    List<CandidateCrawlAction> actions = new ArrayList<>();
//	    actions.add(action);
//	    candidateActionCache.addActions(actions, stateMachine.getCurrentState());
//	}
func (u *UnfiredFragmentCandidates) ReAddAction(action *CandidateCrawlAction, stateID string) {
	if action == nil {
		return
	}
	u.AddCrawlActions([]*CandidateCrawlAction{action}, stateID)
	zap.L().Debug("Re-added action for retry without form inputs",
		zap.String("state_id", stateID),
		zap.String("xpath", action.GetCandidateElement().GetIdentification().Value))
}

// TaskDone indicates that a task is done. A state claimed by PollStateByPriority
// or AwaitState is released (and the active count drops); otherwise this pairs
// with AwaitNewTask/GetNextNonDuplicate. Either way the state is re-queued when
// it still has actions, and every AwaitState waiter is woken: the release may
// have made the state pollable again or brought the active count to zero.
func (u *UnfiredFragmentCandidates) TaskDone(stateID string) {
	u.consumersLock.Lock()
	defer u.consumersLock.Unlock()

	u.mu.Lock()
	if u.claimed[stateID] {
		delete(u.claimed, stateID)
		u.active.Add(-1)
	} else {
		atomic.AddInt32(&u.runningConsumers, -1)
	}
	if len(u.cache[stateID]) > 0 {
		u.addPendingStateLocked(stateID)
	}
	u.stateReady.Broadcast()
	u.mu.Unlock()

	zap.L().Debug("Task done",
		zap.String("state_id", stateID),
		zap.Int32("active_consumers", u.active.Load()),
		zap.Int32("running_consumers", atomic.LoadInt32(&u.runningConsumers)),
		zap.Int32("pending_states", atomic.LoadInt32(&u.pendingStates)))
}

// PurgeActionsForState removes all actions for a state and moves to unreachable cache.
func (u *UnfiredFragmentCandidates) PurgeActionsForState(stateID string) {
	u.mu.Lock()
	defer u.mu.Unlock()

	zap.L().Debug("Purging actions for state", zap.String("state_id", stateID))

	u.removeStateFromQueueLocked(stateID)
	removed := u.cache[stateID]
	delete(u.cache, stateID)

	if len(removed) > 0 {
		atomic.AddInt64(&u.unfiredActionsCount, int64(len(removed)))
		zap.L().Debug("Moving purged actions to unreachable cache",
			zap.String("state_id", stateID),
			zap.Int("count", len(removed)))
		u.unreachableCache[stateID] = removed
	}

	atomic.AddInt64(&u.crawlerLostCount, 1)
}

// StateUpdated handles a state being updated.
func (u *UnfiredFragmentCandidates) StateUpdated(stateID string) {
	zap.L().Debug("Purging actions for updated state", zap.String("state_id", stateID))
	u.PurgeActionsForState(stateID)
}

// Form input caching methods

// MapInput stores worked form inputs for an eventable.
func (u *UnfiredFragmentCandidates) MapInput(event *Eventable, worked []*FormInput) {
	u.mu.Lock()
	defer u.mu.Unlock()

	zap.L().Debug("Mapping worked inputs",
		zap.Int64("event_id", event.ID),
		zap.Int("count", len(worked)))

	event.SetRelatedFormInputs(worked)
	u.inputMap[event.ID] = worked
}

// GetInput returns cached form inputs for an eventable.
func (u *UnfiredFragmentCandidates) GetInput(event *Eventable) []*FormInput {
	u.mu.RLock()
	defer u.mu.RUnlock()

	return u.inputMap[event.ID]
}

// DisableInputsForAction marks an action to skip form inputs.
func (u *UnfiredFragmentCandidates) DisableInputsForAction(action *CandidateCrawlAction) bool {
	u.mu.Lock()
	defer u.mu.Unlock()

	if u.skipInputs[action] {
		return false
	}
	u.skipInputs[action] = true
	return true
}

// ShouldDisableInputForAction checks if form inputs should be skipped for an action.
func (u *UnfiredFragmentCandidates) ShouldDisableInputForAction(action *CandidateCrawlAction) bool {
	u.mu.RLock()
	defer u.mu.RUnlock()

	return u.skipInputs[action]
}

// ShouldDisableInputForPath checks if form inputs should be skipped for an eventable.
func (u *UnfiredFragmentCandidates) ShouldDisableInputForPath(event *Eventable) bool {
	u.mu.RLock()
	defer u.mu.RUnlock()

	return u.skipInputsForPath[event.ID]
}

// Statistics and utility methods

// Stats represents queue statistics.
type Stats struct {
	TotalPending int
	TotalSeen    int
}

// Stats returns queue statistics.
func (u *UnfiredFragmentCandidates) Stats() Stats {
	u.mu.RLock()
	defer u.mu.RUnlock()

	// Summed inline: calling GetTotalPendingActions here would re-take the read
	// lock, which deadlocks once a writer queues between the two acquisitions.
	pending := 0
	for _, actions := range u.cache {
		pending += len(actions)
	}
	return Stats{
		TotalPending: len(u.cache),
		TotalSeen:    pending,
	}
}

// RecordStateCreation records when a state was created (for OLDEST_FIRST mode).
// Discovery order is already captured by the statesWithCandidates FIFO queue
// (a state is enqueued when its actions are added), which PollStateByPriority
// selects from — so this needs no separate bookkeeping and stays a no-op.
func (u *UnfiredFragmentCandidates) RecordStateCreation(stateID string) {
	// No-op: statesWithCandidates already preserves discovery order.
}

// PollStateByPriority claims the next state to work on based on crawl
// strategy, without blocking. Returns empty string if no unclaimed state has
// pending actions. A returned state is claimed until TaskDone(stateID).
// Note: strategy is interface{} to avoid import cycle with config package.
func (u *UnfiredFragmentCandidates) PollStateByPriority(strategy interface{}) string {
	u.mu.Lock()
	defer u.mu.Unlock()

	stateID := u.nextUnclaimedStateLocked()
	if stateID != "" {
		u.claimLocked(stateID)
	}
	return stateID
}

// AwaitState claims the next state to work on, blocking while every state with
// pending actions is claimed by another consumer that may still add more. It
// returns:
//   - (stateID, nil): a claimed state; release it with TaskDone(stateID).
//   - ("", nil): the frontier is drained — no unclaimed state has pending
//     actions and no consumer is active (the Crawljax termination rule), or the
//     candidates were closed. Every other waiter observes the same and returns.
//   - ("", ctx.Err()): ctx ended while waiting.
//
// Note: strategy is any to avoid import cycle with config package.
func (u *UnfiredFragmentCandidates) AwaitState(ctx context.Context, strategy any) (string, error) {
	// A cancelled ctx must wake a waiter. Taking mu before broadcasting means
	// the broadcast cannot fall between a waiter's ctx check and its Wait.
	stop := context.AfterFunc(ctx, func() {
		u.mu.Lock()
		u.stateReady.Broadcast()
		u.mu.Unlock()
	})
	defer stop()

	u.mu.Lock()
	defer u.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if u.closed {
			return "", nil
		}
		if stateID := u.nextUnclaimedStateLocked(); stateID != "" {
			u.claimLocked(stateID)
			return stateID, nil
		}
		if u.active.Load() == 0 {
			// Drained: nobody is crawling, so nobody can add work. Wake the
			// other waiters so they see it too.
			u.stateReady.Broadcast()
			return "", nil
		}
		u.stateReady.Wait()
	}
}

// claimLocked marks stateID as handed to a consumer. Must be called with mu held.
func (u *UnfiredFragmentCandidates) claimLocked(stateID string) {
	u.claimed[stateID] = true
	u.active.Add(1)
}

// nextUnclaimedStateLocked picks the next unclaimed state with pending actions.
// Must be called with mu held.
func (u *UnfiredFragmentCandidates) nextUnclaimedStateLocked() string {
	// Select in the deterministic order states were discovered — the FIFO
	// statesWithCandidates queue — NOT Go's randomized map iteration. The old
	// map-range made state scheduling nondeterministic (a different order every
	// run) and silently ignored the configured strategy; FIFO gives the BFS-style
	// progression "normal"/"oldest_first" intend, while adaptive/MAB still drives
	// ACTION selection within a state via PollByMode.
	for _, stateID := range u.statesWithCandidates.Snapshot() {
		if len(u.cache[stateID]) > 0 && !u.claimed[stateID] {
			return stateID
		}
	}
	// Fallback: the queue and cache can drift (e.g. a state whose actions were
	// restored directly into the cache). Scan the cache so a state with pending
	// actions is never stranded just because it is missing from the queue.
	for stateID, actions := range u.cache {
		if len(actions) > 0 && !u.claimed[stateID] {
			return stateID
		}
	}
	return ""
}

// PurgeState removes all actions for a state.
// Alias for PurgeActionsForState for API compatibility.
func (u *UnfiredFragmentCandidates) PurgeState(stateID string) {
	u.PurgeActionsForState(stateID)
}

// CrawlStrategyAdaptive is the adaptive strategy constant to avoid import cycle.
// Must match config.CrawlStrategyAdaptive value.
const CrawlStrategyAdaptive = "adaptive"

// PollByMode polls an action using the specified mode.
// - afterBacktrack=true: Use fragment-based prioritization (just after backtrack)
// - afterBacktrack=false: Use simple FIFO (during normal DFS)
// Note: strategy is any to avoid import cycle with config package.
// When strategy is "adaptive" and mabPolicy is set, uses MAB-based selection.
func (u *UnfiredFragmentCandidates) PollByMode(stateID string, strategy any, afterBacktrack bool) *CandidateCrawlAction {
	// Check if adaptive strategy with MAB policy
	// Handle both string and config.CrawlStrategy types (which is a string alias)
	var isAdaptive bool
	switch s := strategy.(type) {
	case string:
		isAdaptive = s == CrawlStrategyAdaptive
	default:
		// config.CrawlStrategy is a string type alias, use fmt.Sprint
		isAdaptive = fmt.Sprint(s) == CrawlStrategyAdaptive
	}

	if isAdaptive && u.mabPolicy != nil {
		return u.pollByMAB(stateID)
	}

	// Default: simple FIFO mode
	return u.PollActionOrNullSimple(stateID)
}

// pollByMAB selects an action using Multi-Armed Bandit policy.
// RLCRAWLER PARITY: Matches Stateless_RL_algorithm.py choose_action()
func (u *UnfiredFragmentCandidates) pollByMAB(stateID string) *CandidateCrawlAction {
	u.mu.Lock()
	defer u.mu.Unlock()

	actions := u.cache[stateID]
	if len(actions) == 0 {
		return nil
	}

	// Register actions with MAB and collect IDs
	actionIDs := make([]string, len(actions))
	for i, act := range actions {
		actionID := act.GetCandidateElement().GetIdentification().Value
		actionIDs[i] = actionID
		if sp, ok := u.mabPolicy.(signatureMABPolicy); ok {
			sp.AddActionWithSignature(stateID, actionID, CandidateSignature(act.GetCandidateElement()))
		} else {
			u.mabPolicy.AddAction(stateID, actionID)
		}
	}

	// Trigger probability calculation (firstCall logic)
	probs := make([]float64, len(actionIDs))
	for i, aid := range actionIDs {
		probs[i] = u.mabPolicy.GetProbability(stateID, aid)
	}

	// Log all action probabilities for debugging
	zap.L().Debug("MAB action probabilities",
		zap.String("state", stateID),
		zap.Int("num_actions", len(actionIDs)),
		zap.Float64s("probabilities", probs))

	// MAB selection using probabilities
	selectedID := u.mabPolicy.SelectAction(stateID, actionIDs)
	if selectedID == "" {
		zap.L().Debug("MAB returned empty selection, falling back to FIFO")
		// Fallback to FIFO
		act := actions[0]
		u.cache[stateID] = actions[1:]
		if len(u.cache[stateID]) == 0 {
			delete(u.cache, stateID)
			u.removeStateFromQueueLocked(stateID)
		}
		return act
	}

	// Find selected probability for logging
	selectedProb := 0.0
	for i, aid := range actionIDs {
		if aid == selectedID {
			selectedProb = probs[i]
			break
		}
	}

	// Find and remove selected action from cache
	for i, act := range actions {
		if actionIDs[i] == selectedID {
			zap.L().Debug("MAB selected action",
				zap.String("state", stateID),
				zap.String("action", selectedID),
				zap.Float64("probability", selectedProb),
				zap.Int("index", i),
				zap.Int("total", len(actions)))
			u.cache[stateID] = append(actions[:i], actions[i+1:]...)
			if len(u.cache[stateID]) == 0 {
				delete(u.cache, stateID)
				u.removeStateFromQueueLocked(stateID)
			}
			return act
		}
	}

	// Should not reach here, but fallback to FIFO
	zap.L().Warn("MAB selected ID not found, falling back to FIFO",
		zap.String("selectedID", selectedID))
	act := actions[0]
	u.cache[stateID] = actions[1:]
	if len(u.cache[stateID]) == 0 {
		delete(u.cache, stateID)
		u.removeStateFromQueueLocked(stateID)
	}
	return act
}

// SetMABPolicy sets the MAB policy for adaptive action selection.
func (u *UnfiredFragmentCandidates) SetMABPolicy(policy MABPolicy) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.mabPolicy = policy
}

// MarkExecuted marks an action as executed.
// Currently a no-op as UnfiredFragmentCandidates doesn't track execution state.
func (u *UnfiredFragmentCandidates) MarkExecuted(action *CandidateCrawlAction) {
	zap.L().Debug("Action marked as executed",
		zap.String("action", action.String()))
}

// HasPending returns true if there are any pending actions.
func (u *UnfiredFragmentCandidates) HasPending() bool {
	u.mu.RLock()
	defer u.mu.RUnlock()

	for _, actions := range u.cache {
		if len(actions) > 0 {
			return true
		}
	}
	return false
}
