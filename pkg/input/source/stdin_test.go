package source

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestStdinSource_UTF8BOM(t *testing.T) {
	s := NewStdinSource(strings.NewReader("\xef\xbb\xbfhttps://a.example/x\nhttps://b.example/y\n"), nil)
	ctx := context.Background()

	for _, wantHost := range []string{"a.example", "b.example"} {
		item, err := s.Next(ctx)
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if got := item.Request.Service().Host(); got != wantHost {
			t.Errorf("host = %q, want %q", got, wantHost)
		}
	}
	if _, err := s.Next(ctx); !errors.Is(err, io.EOF) {
		t.Errorf("third Next = %v, want io.EOF", err)
	}
}
