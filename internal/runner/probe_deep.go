package runner

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// runProbeDeepTop is --deep-top N: the fingerprint phase's reads, sent to the N
// origins the sweep ranked highest.
func (r *Runner) runProbeDeepTop(ctx context.Context, infra *phaseInfra, workers int) error {
	n := r.options.ProbeDeepTop
	if n <= 0 || r.repository == nil || ctx.Err() != nil {
		return nil
	}
	started := time.Now()
	pages, err := r.repository.SweepPagesByScore(ctx, r.options.ProjectUUID, infra.scanUUID)
	if err != nil {
		return err
	}
	origins, blocked, repeated := topOrigins(pages, n)
	if len(origins) == 0 {
		r.printPhaseDetail("Deep: " + terminal.Gray("no page to read further"))
		return nil
	}
	depth := fingerprintDepthFor(r.options, len(origins))
	answered, _, err := r.fingerprintOriginsAt(ctx, infra, workers, depth, origins)
	if err != nil {
		return err
	}
	detail := fmt.Sprintf("Deep: %s of the top %s origin(s) answered, %s depth",
		terminal.Orange(strconv.Itoa(answered)), terminal.HiTeal(strconv.Itoa(len(origins))), depth)
	if blocked > 0 {
		detail += terminal.Gray(fmt.Sprintf(" | %d blocked, skipped", blocked))
	}
	if repeated > 0 {
		detail += terminal.Gray(fmt.Sprintf(" | %d with a page already chosen, skipped", repeated))
	}
	r.printPhaseDetail(detail + " in " + terminal.HiPurple(fmtDuration(time.Since(started))) +
		terminal.Gray(" (read with 'vigolium hosts --has fingerprint')"))
	return nil
}

// topOrigins picks the first n origins of pages (highest score first), one per
// distinct page. An origin is judged by its best page: a redirect says nothing
// about it, and a block page is the edge's answer rather than its own.
func topOrigins(pages []*database.HTTPRecord, n int) (origins []fingerprintOrigin, blocked, repeated int) {
	seenOrigin, seenPage := map[string]bool{}, map[string]bool{}
	for _, p := range pages {
		if len(origins) == n {
			break
		}
		if p.StatusCode >= 300 && p.StatusCode < 400 {
			continue
		}
		base := endpointURL(p.Scheme, p.Hostname, p.Port, "")
		if seenOrigin[base] {
			continue
		}
		seenOrigin[base] = true
		if isBlockedRecord(p) {
			blocked++
			continue
		}
		page := p.ResponseShape
		if page == "" {
			page = strconv.Itoa(p.StatusCode) + "\x00" + p.ResponseTitle + "\x00" + p.ResponseNormHash
		}
		if seenPage[page] {
			repeated++
			continue
		}
		seenPage[page] = true
		origins = append(origins, fingerprintOrigin{baseURL: base, host: p.Hostname, port: p.Port})
	}
	return origins, blocked, repeated
}

// isBlockedRecord reports a stored block page (executor's KeepBlocked remark).
func isBlockedRecord(p *database.HTTPRecord) bool {
	for _, remark := range p.Remarks {
		if strings.HasPrefix(remark, "blocked:") {
			return true
		}
	}
	return false
}
