package crawler

import (
	"sync"
	"testing"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/browser"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/form"
)

// Each tab fills forms with its own handler: a handler's random source is not
// safe for concurrent use, so a page must never be filled through another
// tab's handler.
func TestFormHandlerForUsesTheTabsOwnHandler(t *testing.T) {
	c := newTestCrawler(t, 0)
	primaryPage, tabPage, strayPage := &browser.Page{}, &browser.Page{}, &browser.Page{}
	c.primary.page = primaryPage
	tabHandler := form.NewHandler(c.config)
	c.extraTabs = []*tabWorker{{id: 1, page: tabPage, formHandler: tabHandler}}

	if got := c.formHandlerFor(tabPage); got != tabHandler {
		t.Error("an extra tab's page must be filled with that tab's handler")
	}
	if got := c.formHandlerFor(primaryPage); got != c.formHandler {
		t.Error("the primary tab's page must be filled with the primary handler")
	}
	if got := c.formHandlerFor(strayPage); got != c.formHandler {
		t.Error("a page that belongs to no extra tab falls back to the primary handler")
	}
	if got := c.formHandlerFor(nil); got != c.formHandler {
		t.Error("a nil page falls back to the primary handler")
	}

	// Lookups from several tabs at once are safe (run under -race).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = c.formHandlerFor(tabPage)
			}
		}()
	}
	wg.Wait()
}
