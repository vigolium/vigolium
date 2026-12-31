package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/vigolium/vigolium/pkg/core"
	"github.com/vigolium/vigolium/pkg/diagnostics"
	"github.com/vigolium/vigolium/pkg/http"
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
// Targets that did not answer the preflight are checked again after the others,
// with the preflight's fan-out, and only those that answer now are fetched: a
// target that has come back is seeded, and a list of dead hosts is not waited
// out at --concurrency. Without a wider fan-out than that, they are fetched like
// the others.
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

	input, recheck := r.inputSource, (*recheckSource)(nil)
	if probeWidth(diagnostics.OpenFileLimit()) > r.options.Concurrency && r.anyTargetDown() {
		recheck = r.recheckUnreachable(infra)
		input = recheck
	}
	executor := core.NewExecutor(executorCfg, input, nil, nil)
	_, err := executor.Execute(ctx)
	r.currentPhase.Load().noteExecution(executor.Report())
	if err != nil {
		return err
	}

	processed := executor.Processed()
	if recheck != nil {
		processed += recheck.stillDown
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

// recheckSource serves an input source's items, except that those whose target
// did not answer the preflight wait until the others are served. Then recheck
// probes them together, and the ones that answer are served (see recheckHeld).
// After EOF, stillDown counts the items left out. Next is called by one goroutine.
type recheckSource struct {
	source.InputSource
	down    func(target string) bool
	recheck func(ctx context.Context, targets []string) map[string]*preflightProbe

	held      []*work.WorkItem
	stillDown int64
	rechecked bool
}

// targetDown reports whether target was sent the preflight GET and did not answer.
func (r *Runner) targetDown(target string) bool {
	probe := r.preflightFor(target)
	return probe != nil && !probe.reached
}

func (r *Runner) anyTargetDown() bool {
	return slices.ContainsFunc(r.options.Targets, r.targetDown)
}

// recheckUnreachable wraps the runner's input for the seed phase.
func (r *Runner) recheckUnreachable(infra *phaseInfra) *recheckSource {
	return &recheckSource{
		InputSource: r.inputSource,
		down:        r.targetDown,
		recheck: func(ctx context.Context, targets []string) map[string]*preflightProbe {
			// Per server, what the seed's workers would send it.
			perServer := max(r.options.Concurrency, 1)
			return probePreflightTargets(ctx, infra.httpRequester, targets, perServer, probeServer(r.options.ProxyURL), false)
		},
	}
}

func (s *recheckSource) Next(ctx context.Context) (*work.WorkItem, error) {
	for !s.rechecked {
		item, err := s.InputSource.Next(ctx)
		switch {
		case errors.Is(err, io.EOF):
			s.rechecked = true
			s.recheckHeld(ctx)
		case err != nil || !s.down(item.Target):
			return item, err
		default:
			s.held = append(s.held, item)
		}
	}
	if len(s.held) == 0 {
		return nil, io.EOF
	}
	item := s.held[0]
	s.held = s.held[1:]
	return item, nil
}

// recheckHeld drops the held items whose target failed to answer again. One not
// really asked stays, for the executor to account for: ctx was cancelled, or
// the breaker or the request budget refused it (class other).
func (s *recheckSource) recheckHeld(ctx context.Context) {
	if len(s.held) == 0 {
		return
	}
	targets := make([]string, len(s.held))
	for i, item := range s.held {
		targets[i] = item.Target
	}
	probes := s.recheck(ctx, targets)
	up := s.held[:0]
	for _, item := range s.held {
		if probe := probes[preflightKey(item.Target)]; probe != nil && !probe.reached && probe.class != http.TransportErrOther {
			s.stillDown++
			item.Complete()
			continue
		}
		up = append(up, item)
	}
	s.held = up
}

// Count is the size of the wrapped source, for the phase's progress.
func (s *recheckSource) Count() int64 { return source.GetTotal(s.InputSource) }
