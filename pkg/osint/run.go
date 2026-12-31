package osint

import (
	"context"
	"slices"
	"strings"
	"sync"
)

// task is one source asked about one query.
type task struct {
	source, query string
	run           func(context.Context) error
}

// runTasks runs tasks concurrently and returns the failures, keys removed,
// ordered by source.
func runTasks(ctx context.Context, tasks []task, redact redactor) []SourceError {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs = []SourceError{}
		sem  = make(chan struct{}, 8)
	)
	for _, t := range tasks {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			err := ctx.Err()
			if err == nil {
				err = t.run(ctx)
			}
			if err != nil {
				mu.Lock()
				defer mu.Unlock()
				errs = append(errs, SourceError{Source: t.source, Query: t.query, Error: redact.text(err.Error())})
			}
		})
	}
	wg.Wait()
	slices.SortFunc(errs, func(a, b SourceError) int {
		return strings.Compare(a.Source+"\x00"+a.Query, b.Source+"\x00"+b.Query)
	})
	return errs
}

// Result is what a set of sources answered.
type Result[T any] struct {
	Items []T
	// Sources are the ones asked; Errors, those of them that failed.
	Sources []string
	Errors  []SourceError
}

func taskSources(tasks []task) []string {
	var names []string
	for _, t := range tasks {
		names = addUnique(names, t.source)
	}
	slices.Sort(names)
	return names
}

// pick returns the requested sources, or all of them when none was named, and
// the first name that is not a source.
func pick(known, requested []string) (sources []string, unknown string) {
	if len(requested) == 0 {
		return known, ""
	}
	for _, r := range requested {
		r = strings.ToLower(strings.TrimSpace(r))
		if !slices.Contains(known, r) {
			return nil, r
		}
		if !slices.Contains(sources, r) {
			sources = append(sources, r)
		}
	}
	return sources, ""
}

func addUnique(list []string, v string) []string {
	if v == "" || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}
