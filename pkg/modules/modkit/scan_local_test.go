package modkit_test

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/modules/modkit"
)

// scanLocalValue is the per-scan value the tests keep in a ScanLocal.
type scanLocalValue struct{ n int }

func TestScanLocal_GetCreatesOncePerContext(t *testing.T) {
	t.Parallel()
	var local modkit.ScanLocal[scanLocalValue]
	a, b := &modkit.ScanContext{}, &modkit.ScanContext{}

	created := 0
	newT := func() *scanLocalValue {
		created++
		return &scanLocalValue{}
	}

	first := local.Get(a, newT)
	require.NotNil(t, first)
	second := local.Get(a, newT)
	assert.Same(t, first, second, "the same context returns the same value")
	assert.Equal(t, 1, created, "newT runs once per context")

	other := local.Get(b, newT)
	require.NotNil(t, other)
	assert.NotSame(t, first, other, "a different context gets its own value")
	assert.Equal(t, 2, created)
	assert.Equal(t, 2, local.Len())
}

func TestScanLocal_TakeRemoves(t *testing.T) {
	t.Parallel()
	var local modkit.ScanLocal[scanLocalValue]
	a := &modkit.ScanContext{}
	newT := func() *scanLocalValue { return &scanLocalValue{} }

	v := local.Get(a, newT)
	assert.Same(t, v, local.Take(a), "Take returns the value Get created")
	assert.Nil(t, local.Take(a), "a second Take finds nothing")
	assert.Nil(t, local.Take(&modkit.ScanContext{}), "a never-seen context has no value")
	assert.Equal(t, 0, local.Len())
}

func TestScanLocal_NilContextIsAKey(t *testing.T) {
	t.Parallel()
	var local modkit.ScanLocal[scanLocalValue]

	v := local.Get(nil, func() *scanLocalValue { return &scanLocalValue{n: 7} })
	require.NotNil(t, v)
	assert.Equal(t, 1, local.Len())

	got := local.Take(nil)
	require.Same(t, v, got)
	assert.Equal(t, 7, got.n)
	assert.Equal(t, 0, local.Len())
}

func TestScanLocal_ConcurrentGet(t *testing.T) {
	t.Parallel()
	var local modkit.ScanLocal[scanLocalValue]
	a := &modkit.ScanContext{}

	var created atomic.Int32
	newT := func() *scanLocalValue {
		created.Add(1)
		return &scanLocalValue{}
	}

	const goroutines = 32
	got := make([]*scanLocalValue, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i] = local.Get(a, newT)
		}(i)
	}
	wg.Wait()

	require.NotNil(t, got[0])
	for i := 1; i < goroutines; i++ {
		assert.Same(t, got[0], got[i], "every goroutine receives the same value")
	}
	assert.Equal(t, int32(1), created.Load(), "newT runs exactly once")
	assert.Equal(t, 1, local.Len())
}
