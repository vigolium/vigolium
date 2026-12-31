package osint

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// SourceError is one source's failure, with any API key removed.
type SourceError struct {
	Source string `json:"source"`
	// Query is the domain, address or search it was asked about.
	Query string `json:"query,omitempty"`
	Error string `json:"error"`
}

// Result is what a set of sources answered.
type Result[T any] struct {
	Items []T
	// Sources are the ones asked; Errors, those of them that failed.
	Sources []string
	Errors  []SourceError
	// NoKey are the selected sources that need a key and have none.
	NoKey []string
}

// task is one source asked about one query.
type task struct {
	source, query string
	run           func(context.Context) error
}

// taskLimit is how many tasks run at once when nothing asks for another number.
const taskLimit = 8

// runTasks runs tasks, at most limit at once, and returns the failures, keys
// removed, ordered by source.
func runTasks(ctx context.Context, limit int, tasks []task, redact redactor) []SourceError {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs = []SourceError{}
		sem  = make(chan struct{}, limit)
	)
	for _, t := range tasks {
		sem <- struct{}{}
		wg.Go(func() {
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
	sortErrors(errs)
	return errs
}

func sortErrors(errs []SourceError) {
	slices.SortFunc(errs, func(a, b SourceError) int {
		return strings.Compare(a.Source+"\x00"+a.Query, b.Source+"\x00"+b.Query)
	})
}

// lookupEach asks one source about each query, at most limit at once, and
// returns the answers in the order of the queries.
func lookupEach[T any](ctx context.Context, source string, limit int, queries []string, fetch func(ctx context.Context, i int) ([]T, error)) *Result[T] {
	found := make([][]T, len(queries))
	tasks := make([]task, len(queries))
	for i, q := range queries {
		tasks[i] = task{source, q, func(ctx context.Context) (err error) {
			found[i], err = fetch(ctx, i)
			return err
		}}
	}
	errs := runTasks(ctx, limit, tasks, newRedactor(nil))
	return &Result[T]{Items: append([]T{}, slices.Concat(found...)...), Sources: []string{source}, Errors: errs}
}

func taskSources(tasks []task) []string {
	var names []string
	for _, t := range tasks {
		names = addUnique(names, t.source)
	}
	slices.Sort(names)
	return names
}

// pick returns the requested sources, or all of them when none was named.
func pick(known, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return known, nil
	}
	var sources []string
	for _, r := range requested {
		r = strings.ToLower(strings.TrimSpace(r))
		if !slices.Contains(known, r) {
			return nil, fmt.Errorf("unknown source %q (want %s)", r, strings.Join(known, ", "))
		}
		sources = addUnique(sources, r)
	}
	return sources, nil
}

func addUnique(list []string, v string) []string {
	if v == "" || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

// firstPositive returns the first value above zero.
func firstPositive[T ~int | ~int64](values ...T) T {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

// memo computes one value per key; concurrent callers share the first's.
type memo[V any] struct {
	mu   sync.Mutex
	once map[string]func() V
}

func (m *memo[V]) get(key string, compute func() V) V {
	m.mu.Lock()
	f := m.once[key]
	if f == nil {
		f = sync.OnceValue(compute)
		if m.once == nil {
			m.once = map[string]func() V{}
		}
		m.once[key] = f
	}
	m.mu.Unlock()
	return f()
}
