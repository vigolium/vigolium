package crawler

import (
	"testing"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/condition"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
)

// =============================================================================
// Tests for crawler initialization, reset behavior, invariant handling,
// and form trainer configuration.
// =============================================================================

// TestCrawlerNew tests crawler initialization.
// Expected: crawler != nil, graph initialized, queue initialized, config set
func TestCrawlerNew(t *testing.T) {
	cfg, err := config.New("http://example.com")
	if err != nil {
		t.Fatalf("config.New failed: %v", err)
	}

	crawler, err := New(cfg)

	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	if crawler == nil {
		t.Fatal("New() returned nil crawler")
	}

	if crawler.graph == nil {
		t.Error("crawler.graph is nil, want initialized graph")
	}

	if crawler.candidates == nil {
		t.Error("crawler.candidates is nil, want initialized candidates")
	}

	if crawler.config == nil {
		t.Error("crawler.config is nil, want config set")
	}

	if crawler.config.URL.String() != "http://example.com" {
		t.Errorf("crawler.config.URL = %s, want http://example.com",
			crawler.config.URL.String())
	}
}

// TestCrawlerNewInvalidConfig tests crawler rejects invalid config.
func TestCrawlerNewInvalidConfig(t *testing.T) {
	// Empty URL should fail validation
	cfg := &config.Config{}

	_, err := New(cfg)

	if err == nil {
		t.Error("New() with invalid config returned nil error, want error")
	}
}

// TestCrawlerIsRunning tests running state tracking.
// Expected: initial state is not running
func TestCrawlerIsRunning(t *testing.T) {
	cfg, err := config.New("http://example.com")
	if err != nil {
		t.Fatalf("config.New failed: %v", err)
	}

	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	if crawler.running {
		t.Error("crawler.running = true initially, want false")
	}
}

// TestCrawlerAddEventableCondition tests eventable condition configuration.
func TestCrawlerAddEventableCondition(t *testing.T) {
	cfg, err := config.New("http://example.com")
	if err != nil {
		t.Fatalf("config.New failed: %v", err)
	}

	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	// Initial eventable conditions checker is initialized
	ec := crawler.GetEventableConditions()
	if ec == nil {
		t.Fatal("GetEventableConditions() returned nil, want initialized checker")
	}

	// Initial count is 0
	if ec.Count() != 0 {
		t.Errorf("initial eventable condition count = %d, want 0", ec.Count())
	}

	// Add an eventable condition using correct API: NewEventableCondition()
	cond := condition.NewEventableCondition().
		InXPathScope("//form").
		WithDescription("Test form condition")
	crawler.AddEventableCondition(cond)

	// Count increases by 1
	expectedCount := 1
	if ec.Count() != expectedCount {
		t.Errorf("eventable condition count after Add = %d, want %d",
			ec.Count(), expectedCount)
	}
}

// TestCrawlerStateMachineNotInitializedBeforeCrawl tests StateMachine is nil before crawl.
func TestCrawlerStateMachineNotInitializedBeforeCrawl(t *testing.T) {
	cfg, err := config.New("http://example.com")
	if err != nil {
		t.Fatalf("config.New failed: %v", err)
	}

	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	// It gets initialized in initializeIndexState() during Crawl()
	if crawler.primary.stateMachine != nil {
		t.Error("crawler.primary.stateMachine should be nil before Crawl() is called")
	}

	// crawlPath is also nil before crawl
	if crawler.primary.crawlPath != nil {
		t.Error("crawler.primary.crawlPath should be nil before Crawl() is called")
	}
}

// TestCrawlerStatsInitialized tests stats are initialized.
func TestCrawlerStatsInitialized(t *testing.T) {
	cfg, err := config.New("http://example.com")
	if err != nil {
		t.Fatalf("config.New failed: %v", err)
	}

	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	// All stats should be 0 initially
	if crawler.stats.StatesDiscovered != 0 {
		t.Errorf("StatesDiscovered = %d, want 0", crawler.stats.StatesDiscovered)
	}
	if crawler.stats.StatesDuplicate != 0 {
		t.Errorf("StatesDuplicate = %d, want 0", crawler.stats.StatesDuplicate)
	}
	if crawler.stats.ActionsExecuted != 0 {
		t.Errorf("ActionsExecuted = %d, want 0", crawler.stats.ActionsExecuted)
	}
	if crawler.stats.ActionsFailed != 0 {
		t.Errorf("ActionsFailed = %d, want 0", crawler.stats.ActionsFailed)
	}
	if crawler.stats.FormsSubmitted != 0 {
		t.Errorf("FormsSubmitted = %d, want 0", crawler.stats.FormsSubmitted)
	}
	if crawler.stats.BacktrackCount != 0 {
		t.Errorf("BacktrackCount = %d, want 0", crawler.stats.BacktrackCount)
	}
	if crawler.stats.InvariantFails != 0 {
		t.Errorf("InvariantFails = %d, want 0", crawler.stats.InvariantFails)
	}
}
