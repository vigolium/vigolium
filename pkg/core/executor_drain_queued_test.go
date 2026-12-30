package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules"
	"github.com/vigolium/vigolium/pkg/work"
)

// eofHookSource runs onEOF before it first reports io.EOF.
type eofHookSource struct {
	sliceSource
	onEOF func()
}

func (s *eofHookSource) Next(ctx context.Context) (*work.WorkItem, error) {
	item, err := s.sliceSource.Next(ctx)
	if errors.Is(err, io.EOF) && s.onEOF != nil {
		s.onEOF()
		s.onEOF = nil
	}
	return item, err
}

// Items still queued when the source ends are processed even if no item is in
// flight at that moment. The workers finish the items they hold and then stay
// out of the queue for a while; the drain must not take that for "done".
func TestExecuteWaitsForQueuedItems(t *testing.T) {
	const workers, items = 4, 12 // 4 held by workers, 8 filling the queue
	var hits atomic.Int64
	fed := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
		<-fed
	}))
	defer srv.Close()

	pause := NewPauseController()
	e, _ := newTestExecutor(ExecutorConfig{Workers: workers, PauseCtrl: pause}, nil)
	e.cfg.SkipBaseline = false
	e.httpClient = newAbandonTestRequester(t)
	e.pool.feedbackCh = make(chan *work.WorkItem, 16)
	e.scanCtx = &modules.ScanContext{}
	src := &eofHookSource{onEOF: func() {
		pause.Pause()
		close(fed)
		time.AfterFunc(100*time.Millisecond, pause.Resume)
	}}
	for i := range items {
		rr, err := httpmsg.GetRawRequestFromURL(srv.URL + "/" + strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		src.items = append(src.items, work.NewWithModules(rr, nil))
	}
	e.source = src

	if _, err := e.Execute(context.Background()); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if hits.Load() != items {
		t.Errorf("fetched %d of %d items", hits.Load(), items)
	}
}
