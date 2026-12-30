package runner

import (
	"context"
	"fmt"
	"sync"

	"github.com/vigolium/vigolium/pkg/core"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/input/source"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/pkg/work"
	"go.uber.org/zap"
)

// seedCLITargets ingests CLI targets into the database without running deparos or modules.
// This is used when discovery is skipped but downstream phases (KnownIssueScan, DynamicAssessment)
// need DB records to operate on.
//
// Targets that did not answer the preflight are fetched last, once each and
// without the retry the preflight already gave them, at the preflight's width
// rather than --concurrency: they are still tried, so a short blip does not
// drop a target, but a list of dead hosts is not waited out in full again.
func (r *Runner) seedCLITargets(ctx context.Context, infra *phaseInfra) error {
	r.printPhaseStart("Seed", "ingest CLI targets into database (discovery skipped)")

	authWalls := newAuthWallCollector()

	executorCfg := core.ExecutorConfig{
		OnModuleError:  r.noteModuleError,
		Phase:          string(PhaseSeed),
		Workers:        r.options.Concurrency,
		Services:       infra.svc,
		HTTPRequester:  infra.httpRequester,
		Repository:     r.repository,
		ScanUUID:       infra.scanUUID,
		ProjectUUID:    r.options.ProjectUUID,
		ScopeMatcher:   infra.scopeMatcher,
		PauseCtrl:      r.pauseCtrl,
		OnTraffic:      r.makeOnTraffic("seed"),
		OnAuthWall:     authWalls.Observe,
		OnRecordStored: r.onRecordStored(),
		OnResult: func(result *output.ResultEvent) {
			if err := r.output.Write(result); err != nil {
				zap.L().Error("Failed to write result", zap.Error(err))
			}
		},
	}

	var reports []core.ExecutionReport
	var processed, responded int64
	execute := func(cfg core.ExecutorConfig, src source.InputSource) error {
		executor := core.NewExecutor(cfg, src, nil, nil)
		_, err := executor.Execute(ctx)
		rep := executor.Report()
		reports = append(reports, rep)
		processed += executor.Processed()
		responded += rep.Responded
		return err
	}

	live := &holdUnreachableSource{InputSource: r.inputSource, preflightFor: r.preflightFor}
	err := execute(executorCfg, live)
	if held := live.held; err == nil && len(held) > 0 {
		retryCfg := executorCfg
		retryCfg.HTTPRequester = infra.httpRequester.WithoutRetries()
		width := probeConcurrency(r.options.ProxyURL, r.options.Targets)
		for len(held) > 0 && err == nil {
			var batch []*work.WorkItem
			batch, held = takePerHost(held, max(r.options.Concurrency, 1))
			retryCfg.Workers = max(r.options.Concurrency, min(len(batch), width))
			err = execute(retryCfg, &sliceInputSource{items: batch})
		}
	}
	for _, rep := range reports {
		// The runs are one pass over one input, and "nothing answered" is
		// judged over all of it.
		rep.Responded = responded
		r.currentPhase.Load().noteExecution(rep)
	}
	if err != nil {
		return err
	}

	if r.repository != nil && processed > 0 {
		if err := r.repository.IncrementProcessedCount(ctx, infra.scanUUID, processed); err != nil {
			zap.L().Warn("Seed: failed to increment processed count", zap.Error(err))
		}
	}

	zap.L().Info("Seed: CLI targets ingested", zap.Int64("processed", processed))
	r.printPhaseComplete("Seed", fmt.Sprintf("completed — %s items ingested",
		terminal.Orange(fmt.Sprintf("%d", processed))))
	r.reportAuthWalls("Seed", authWalls)
	return nil
}

// holdUnreachableSource passes on the items of a source and keeps back, in
// held, those whose target did not answer the preflight. held is complete once
// the source is exhausted. Without a preflight nothing is held.
type holdUnreachableSource struct {
	source.InputSource
	preflightFor func(url string) *preflightProbe

	mu   sync.Mutex
	held []*work.WorkItem
}

func (s *holdUnreachableSource) Next(ctx context.Context) (*work.WorkItem, error) {
	for {
		item, err := s.InputSource.Next(ctx)
		if err != nil {
			return item, err
		}
		target := item.Target
		if target == "" {
			target = item.Request.Target()
		}
		if probe := s.preflightFor(target); probe == nil || probe.reached {
			return item, nil
		}
		s.mu.Lock()
		s.held = append(s.held, item)
		s.mu.Unlock()
	}
}

// Count is the size of the whole input, held items included: the executors that
// run those report no total of their own, so the phase's progress adds up.
func (s *holdUnreachableSource) Count() int64 { return source.GetTotal(s.InputSource) }

// takePerHost splits items into a batch with at most perHost items for each
// host:port and the rest, both in order.
func takePerHost(items []*work.WorkItem, perHost int) (batch, rest []*work.WorkItem) {
	taken := make(map[string]int)
	for _, item := range items {
		key := httpmsg.TargetHostPortKey(item.Request)
		if taken[key] >= perHost {
			rest = append(rest, item)
			continue
		}
		taken[key]++
		batch = append(batch, item)
	}
	return batch, rest
}
