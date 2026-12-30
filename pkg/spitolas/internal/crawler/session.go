package crawler

import (
	"sync"
	"time"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/state"
)

// CrawlSession holds all crawl paths from a crawl session.
type CrawlSession struct {
	mu sync.RWMutex

	// All crawl paths from this session
	CrawlPaths []*state.CrawlPath

	// Session metadata
	StartTime time.Time
	EndTime   time.Time
	Config    *config.Config

	InitialState *state.State
}

// NewCrawlSession creates a new crawl session.
func NewCrawlSession(cfg *config.Config, initialState *state.State) *CrawlSession {
	return &CrawlSession{
		CrawlPaths:   make([]*state.CrawlPath, 0),
		StartTime:    time.Now(),
		Config:       cfg,
		InitialState: initialState,
	}
}

// AddCrawlPath adds a completed crawl path to the session.
func (cs *CrawlSession) AddCrawlPath(path *state.CrawlPath) {
	if path == nil {
		return
	}

	cs.mu.Lock()
	defer cs.mu.Unlock()

	// Close the path if not already closed
	path.Close()

	cs.CrawlPaths = append(cs.CrawlPaths, path)
}

// MarkEnd marks the session as ended.
func (cs *CrawlSession) MarkEnd() {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	if cs.EndTime.IsZero() {
		cs.EndTime = time.Now()
	}
}
