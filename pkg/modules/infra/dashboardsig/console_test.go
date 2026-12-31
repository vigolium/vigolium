package dashboardsig

import (
	"slices"
	"testing"
)

func TestTitleIsProduct(t *testing.T) {
	jenkins, grafana := []string{"jenkins"}, []string{"grafana"}
	for _, tt := range []struct {
		title string
		names []string
		want  bool
	}{
		{"jenkins", jenkins, true},
		{"sign in [jenkins]", jenkins, true},
		{"dashboard [jenkins]", jenkins, true},
		{"home - grafana", grafana, true},
		{"grafana v9.1.0", grafana, true},
		{"welcome to grafana", grafana, true},
		{"grafana enterprise", grafana, true},
		{"how to secure jenkins - acme", jenkins, false},
		{"jenkins administrator wanted", jenkins, false},
		{"grafanalib documentation", grafana, false},
		{"mygrafana", grafana, false},
		{"", grafana, false},
	} {
		if got := TitleIsProduct(tt.title, tt.names); got != tt.want {
			t.Errorf("TitleIsProduct(%q) = %v, want %v", tt.title, got, tt.want)
		}
	}
}

func TestTitleParts(t *testing.T) {
	var got []string
	TitleParts("sign in | acme – e-mail: [web] · 10:30", func(p string) bool { got = append(got, p); return true })
	if want := []string{"sign in", "acme", "e-mail", "web", "10:30"}; !slices.Equal(got, want) {
		t.Errorf("parts = %q, want %q", got, want)
	}
}

func TestIsStrongMarker(t *testing.T) {
	grafana, matomo := &Product{ID: "grafana"}, &Product{ID: "matomo"}
	for _, tt := range []struct {
		p      *Product
		marker string
		want   bool
	}{
		{grafana, "grafanabootdata", true},
		{grafana, "data-something", true},
		{grafana, "grafana", false},
		{grafana, "<title>grafana</title>", false},
		{grafana, "grafana login page", false},
		{matomo, "matomo.js", false},
		{grafana, `class="version"`, false},
	} {
		if got := isStrongMarker(tt.p, tt.marker); got != tt.want {
			t.Errorf("isStrongMarker(%s, %q) = %v, want %v", tt.p.ID, tt.marker, got, tt.want)
		}
	}
}
