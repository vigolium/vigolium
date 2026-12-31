package runner

import (
	"sort"
	"testing"

	"github.com/vigolium/vigolium/pkg/database"
)

func TestBuildKnownIssueScanHostTargets(t *testing.T) {
	tests := []struct {
		name  string
		paths []database.PathTarget
		want  []string
	}{
		{
			name:  "empty input",
			paths: nil,
			want:  nil,
		},
		{
			name: "deduplicates to host only",
			paths: []database.PathTarget{
				{Scheme: "http", Hostname: "localhost", Port: 3000, Path: "/rest/products/search"},
				{Scheme: "http", Hostname: "localhost", Port: 3000, Path: "/api/Challenges/"},
				{Scheme: "http", Hostname: "localhost", Port: 3000, Path: "/"},
			},
			want: []string{"http://localhost:3000"},
		},
		{
			name: "multiple hosts",
			paths: []database.PathTarget{
				{Scheme: "http", Hostname: "localhost", Port: 3000, Path: "/a"},
				{Scheme: "https", Hostname: "example.com", Port: 443, Path: "/b/c"},
			},
			want: []string{"http://localhost:3000", "https://example.com"},
		},
		{
			name: "standard ports omitted",
			paths: []database.PathTarget{
				{Scheme: "http", Hostname: "example.com", Port: 80, Path: "/foo"},
				{Scheme: "https", Hostname: "example.com", Port: 443, Path: "/bar"},
			},
			want: []string{"http://example.com", "https://example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildKnownIssueScanHostTargets(tt.paths)

			if len(got) != len(tt.want) {
				t.Fatalf("got %d targets, want %d\ngot:  %v\nwant: %v", len(got), len(tt.want), got, tt.want)
			}

			sort.Strings(got)
			wantSorted := make([]string, len(tt.want))
			copy(wantSorted, tt.want)
			sort.Strings(wantSorted)

			for i := range got {
				if got[i] != wantSorted[i] {
					t.Errorf("target[%d] = %q, want %q", i, got[i], wantSorted[i])
				}
			}
		})
	}
}

func TestHostURLsFromHostTargets(t *testing.T) {
	tests := []struct {
		name  string
		hosts []database.HostTarget
		want  []string
	}{
		{name: "empty input", hosts: nil, want: nil},
		{
			name: "standard ports omitted, non-standard kept",
			hosts: []database.HostTarget{
				{Scheme: "http", Hostname: "localhost", Port: 3000},
				{Scheme: "http", Hostname: "example.com", Port: 80},
				{Scheme: "https", Hostname: "example.com", Port: 443},
				{Scheme: "https", Hostname: "example.com", Port: 8443},
			},
			want: []string{"http://localhost:3000", "http://example.com", "https://example.com", "https://example.com:8443"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hostURLsFromHostTargets(tt.hosts)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d urls, want %d\ngot:  %v\nwant: %v", len(got), len(tt.want), got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("url[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}
