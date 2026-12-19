// Package tech provides technology detection for pkg/pulse (Result.Tech),
// backed by the Wappalyzer fingerprints Pulse vendors in internal/tech.
//
// It is a separate, opt-in package so that pkg/pulse itself never links
// that code or data. The code is MIT-licensed (projectdiscovery/
// wappalyzergo, see NOTICE), but the fingerprint data derives from the
// Wappalyzer project and its forks, some of which are GPL-licensed:
// check that its terms suit your distribution before importing this
// package.
//
//	p, err := pulse.New(opts, pulse.Hooks{TechDetector: tech.New()})
package tech

import "github.com/theLabXHQ/pulse/internal/techdetect"

// Detector implements pulse.TechDetector. The fingerprints are indexed on
// first use (~150ms, ~27MB of heap). It is safe for concurrent use.
type Detector = techdetect.Detector

// New returns a Detector.
func New() *Detector { return &techdetect.Detector{} }
