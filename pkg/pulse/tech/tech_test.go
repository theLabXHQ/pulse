package tech_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/theLabXHQ/pulse/pkg/pulse"
	"github.com/theLabXHQ/pulse/pkg/pulse/tech"
)

var _ pulse.TechDetector = tech.New()

func TestDetect(t *testing.T) {
	got, err := tech.New().Detect(http.Header{"Server": {"nginx/1.25.3"}}, []byte(`<meta name="generator" content="WordPress 6.4.2">`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got, "Nginx:1.25.3") || !slices.Contains(got, "WordPress:6.4.2") {
		t.Errorf("got %v", got)
	}
}
