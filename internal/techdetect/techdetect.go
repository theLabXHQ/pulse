// Package techdetect adapts the vendored Wappalyzer fingerprints
// (internal/tech) to the engine's TechDetector interface.
//
// It is kept out of the engine's import graph on purpose: the engine only
// sees the interface, so programs that link pkg/pulse without tech
// detection never link internal/tech or its fingerprint data. Only the
// CLI and the opt-in pkg/pulse/tech package import this package.
package techdetect

import (
	"net/http"
	"sort"
	"sync"

	wappalyzer "github.com/theLabXHQ/pulse/internal/tech"
)

// Detector wraps the Wappalyzer fingerprint set (internal/tech). It is
// loaded lazily because indexing the fingerprints costs ~150ms and ~27MB of
// heap, which only -tech-detect runs should pay. The zero value is ready to
// use and safe for concurrent use.
type Detector struct {
	once sync.Once
	w    *wappalyzer.Wappalyze
	err  error
}

// Detect returns the sorted technology names matched by headers and body.
func (t *Detector) Detect(h http.Header, body []byte) ([]string, error) {
	t.once.Do(func() { t.w, t.err = wappalyzer.New() })
	if t.err != nil {
		return nil, t.err
	}
	m := t.w.Fingerprint(h, body)
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}
