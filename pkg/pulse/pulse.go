// Package pulse is the library API of the Pulse HTTP prober.
//
// A Prober probes hosts, URLs and CIDR ranges the way the pulse command
// does and returns pulse.v1 records (docs/SCHEMA.md) as Go values. It is
// meant for programs that embed probing, such as vulnerability scanners,
// and therefore lets the caller own the network:
//
//   - Hooks.DialContext opens every TCP connection Pulse makes (HTTP and
//     HTTPS requests, redirects, favicon fetches, proxies, raw requests,
//     pipelining checks and uTLS impersonation);
//   - Hooks.Resolve replaces Pulse's DNS resolver; with a DialContext and
//     no Resolve, names are not resolved by Pulse at all but passed to the
//     dialer as "host:port";
//   - Hooks.Allow vetoes each target, redirect hop, favicon fetch and
//     discovered host before any packet is sent to it.
//
// Pulse sends no telemetry and, unlike the pulse command, never falls back
// to public DNS resolvers: without hooks it uses the system resolver
// configuration. Environment proxy variables are ignored; set
// Options.Proxy explicitly.
//
// Technology detection is not linked by this package (its fingerprint
// data has licensing terms of its own); plug in a TechDetector, for
// example from github.com/theLabXHQ/pulse/pkg/pulse/tech.
package pulse

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/theLabXHQ/pulse/internal/dns"
	"github.com/theLabXHQ/pulse/internal/engine"
	"github.com/theLabXHQ/pulse/internal/extract"
	"github.com/theLabXHQ/pulse/internal/input"
	"github.com/theLabXHQ/pulse/internal/output"
	"github.com/theLabXHQ/pulse/internal/probe"
	"github.com/theLabXHQ/pulse/internal/target"
	"github.com/theLabXHQ/pulse/internal/version"
)

// SchemaVersion is the value of Result.Schema ("pulse.v1").
const SchemaVersion = version.SchemaVersion

// Result is one pulse.v1 record: the same type, field names and JSON tags
// the pulse command writes with -json (see docs/SCHEMA.md). Encoding it
// with encoding/json (SetEscapeHTML(false)) gives the command's output.
// Result.Raw (never serialized) holds the response itself when
// Options.KeepRaw is set.
type Result = output.Result

// Types of Result fields.
type (
	Raw         = output.Raw     // response headers, body and TLS state (Options.KeepRaw)
	TLSInfo     = output.TLSInfo // "tls"
	Favicon     = output.Favicon // "favicon"
	ASNInfo     = output.ASNInfo // "asn" (not produced by this package)
	ErrorInfo   = output.ErrorInfo
	Hop         = probe.Hop         // an entry of "chain"
	Timing      = probe.Timing      // "timing"
	AttemptInfo = probe.AttemptInfo // an entry of "attempts"
	ErrorClass  = probe.Class       // "error.class"
	ErrorPhase  = probe.Phase       // "error.phase"
)

// Error classes (Result.Error.Class). See docs/SCHEMA.md for all of them.
const (
	ClassDNSNotFound  ErrorClass = probe.ClassDNSNotFound
	ClassDNSTimeout   ErrorClass = probe.ClassDNSTimeout
	ClassDNSError     ErrorClass = probe.ClassDNSError
	ClassConnRefused  ErrorClass = probe.ClassConnRefused
	ClassConnTimeout  ErrorClass = probe.ClassConnTimeout
	ClassTLSHandshake ErrorClass = probe.ClassTLSHandshake
	ClassPolicy       ErrorClass = probe.ClassPolicy
	ClassHostSkipped  ErrorClass = probe.ClassHostSkipped
	ClassCanceled     ErrorClass = probe.ClassCanceled
	ClassOther        ErrorClass = probe.ClassOther
)

// ErrDenied may be returned, wrapped or not, by Hooks.DialContext,
// Hooks.Resolve or Hooks.Allow to mark a refusal by the caller's policy;
// the probe then fails with ClassPolicy ("policy_denied"). Errors from
// Allow are always reported as ClassPolicy.
var ErrDenied = probe.ErrDenied

// Purpose says why Hooks.Allow is asked about a URL.
type Purpose string

// Purposes passed to Hooks.Allow.
const (
	PurposeTarget     Purpose = probe.PurposeTarget     // the first request of a probe attempt (each scheme tried)
	PurposeRedirect   Purpose = probe.PurposeRedirect   // a redirect hop about to be followed
	PurposeFavicon    Purpose = probe.PurposeFavicon    // a favicon fetch (Options.Favicon)
	PurposeVHost      Purpose = probe.PurposeVHost      // a virtual-host check (Options.VHost)
	PurposePipeline   Purpose = probe.PurposePipeline   // a pipelining check (Options.Pipeline)
	PurposeDiscovered Purpose = probe.PurposeDiscovered // a host found by TLSProbe/CSPProbe; the URL has only Host
)

// TechDetector detects technologies from a response for Result.Tech. It
// must be safe for concurrent use.
type TechDetector interface {
	Detect(h http.Header, body []byte) ([]string, error)
}

// Hooks are the caller's network primitives and policy. Every field is
// optional.
type Hooks struct {
	// DialContext opens every TCP connection. addr is "ip:port", or
	// "host:port" when Resolve is nil (the dialer then resolves).
	// Connections it returns should be *net.TCPConn (or wrap one and
	// report a *net.TCPAddr RemoteAddr) for Result.IP to be filled.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Resolve returns the addresses of host. Pulse tries up to four of
	// them, Happy Eyeballs style. Errors should be *net.DNSError (with
	// IsNotFound/IsTimeout) to be classified as dns_*. Pulse does not
	// cache its answers.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// LookupCNAME returns the CNAME chain of host for Options.CNAME when
	// Resolve is set (Pulse's own resolver answers it otherwise).
	LookupCNAME func(ctx context.Context, host string) ([]string, error)
	// Allow is asked before any packet is sent for u. An error vetoes it:
	// a target fails with ClassPolicy, a redirect is not followed (the
	// redirect response is the result, with warning "redirect_denied"), a
	// favicon/vhost/pipeline check is skipped and a discovered host is
	// dropped. It is called concurrently.
	Allow func(ctx context.Context, u *url.URL, purpose Purpose) error
	// TechDetector implements Options.TechDetect.
	TechDetector TechDetector
	// Logf receives diagnostics (level is "info", "warn", "error" or
	// "verbose"). Nil discards them.
	Logf func(level, format string, args ...any)
}

// Options configure a Prober. Start from DefaultOptions.
type Options struct {
	// Ports to probe on every target, nmap-like with optional scheme
	// prefixes: "80,443,8000-8010,http:8080,https:8443". Empty probes the
	// target's own port (or 443 then 80).
	Ports string
	// Paths to probe on every target (joined to the target's path). Empty
	// probes the target's path.
	Paths   []string
	Methods []string // default GET
	Headers http.Header
	// UserAgent overrides the default (a current desktop Chrome).
	UserAgent string
	Body      string // request body
	Proxy     string // http://, https:// or socks5:// proxy; "" = none

	Timeout time.Duration // per attempt, redirects and body read included
	Retries int           // extra attempts after transient network errors

	Concurrency     int     // probes in flight
	HostConcurrency int     // probes in flight per host; 0 = unlimited
	RateLimit       float64 // requests/second across all hosts; 0 = unlimited
	HostRateLimit   float64 // requests/second per host; 0 = unlimited
	Adaptive        bool    // back off per host on 429/503/timeouts, globally on congestion
	MaxHostErrors   int     // skip host:port after N consecutive connection failures; 0 = off
	EnrichWorkers   int     // workers for favicon/tech/vhost/pipeline/CNAME; 0 = auto

	FollowRedirects     bool
	FollowHostRedirects bool // follow only redirects on the same host
	MaxRedirects        int
	MaxBodySize         int64 // decoded body bytes read per response
	HTTP2               bool  // offer h2 via ALPN
	// KeepAlive reuses connections between probes of the same host. Nil
	// means on when there is more than one request per host.
	KeepAlive         *bool
	BothSchemes       bool   // probe HTTPS and HTTP independently instead of falling back
	SNI               string // TLS server name for every request
	TLSImpersonate    bool   // retry blocked HTTPS pages with Chrome's TLS fingerprint
	LeaveDefaultPorts bool   // keep :80/:443 in URLs and Host
	// Deny lists addresses Pulse never connects to (checked after
	// resolution; with a DialContext and no Resolve, on IP literals only).
	Deny []netip.Prefix

	Dedupe        bool // drop repeated targets within one Probe call
	IncludeFailed bool // also return failed probes (Result.Failed)

	Favicon        bool     // fetch the favicon, Shodan-compatible mmh3
	Hashes         []string // body/header hashes: md5, sha1, sha256, sha512, mmh3, simhash
	TechDetect     bool     // Result.Tech; needs Hooks.TechDetector
	CDN            bool     // CDN/WAF/cloud of the connected IP (offline ranges)
	CNAME          bool     // CNAME chain of the host (Pulse's resolver or Hooks.LookupCNAME)
	VHost          bool     // Host-header routing check (1-2 extra requests)
	Pipeline       bool     // HTTP/1.1 pipelining check (one extra connection)
	BodyPreview    int      // first N characters of the body
	IncludeHeaders bool     // Result.Headers
	IncludeBody    bool     // Result.Headers and Result.Body (UTF-8)
	// KeepRaw attaches the final response's headers, raw body (up to
	// MaxBodySize) and TLS state to each successful Result as Result.Raw,
	// so callers can analyse it without fetching again.
	KeepRaw bool

	// Discovery: probe hostnames found in TLS certificates and CSP
	// headers. Off by default; every discovered host also passes
	// Hooks.Allow (PurposeDiscovered) and then each request does again.
	TLSProbe         bool
	CSPProbe         bool
	DiscoverAnyScope bool // follow names outside the source's registrable domain
	DiscoverDepth    int
	DiscoverMax      int
}

// DefaultOptions returns the pulse command's defaults: 50 probes in
// flight, 8 per host, 150 requests/second, 10s timeout, 1 MiB bodies,
// HTTP/2 offered, failed probes included, CDN check on, discovery off.
func DefaultOptions() Options {
	return Options{
		Timeout:         10 * time.Second,
		Concurrency:     50,
		HostConcurrency: 8,
		RateLimit:       150,
		MaxHostErrors:   30,
		MaxRedirects:    10,
		MaxBodySize:     1 << 20,
		HTTP2:           true,
		Dedupe:          true,
		IncludeFailed:   true,
		CDN:             true,
		DiscoverDepth:   1,
		DiscoverMax:     10000,
	}
}

// Stats are cumulative counters over all Probe and ProbeOne calls.
type Stats struct {
	Targets    int64 // targets parsed (a CIDR counts each address)
	Probes     int64 // probe tasks (target x port x path x method)
	Requests   int64 // scheme attempts, retries and enrichment requests
	Alive      int64
	Failed     int64
	Invalid    int64 // input lines that are not targets
	Duplicates int64
	Skipped    int64 // MaxHostErrors
	Discovered int64
	// FailuresByClass counts failed probes per error class.
	FailuresByClass map[ErrorClass]int64
}

// Prober probes targets. It is safe for concurrent use; create it once
// and Close it when done.
type Prober struct {
	opts     Options
	hooks    Hooks
	resolver dns.Resolver
	closeDNS func()
	ports    []target.PortSpec
	hashes   []string

	mu     sync.Mutex
	total  Stats
	active map[*engine.Engine]struct{}
}

// New validates opts and creates a Prober.
func New(opts Options, hooks Hooks) (*Prober, error) {
	if opts.Concurrency <= 0 {
		return nil, errors.New("pulse: Concurrency must be > 0")
	}
	if opts.Timeout <= 0 {
		return nil, errors.New("pulse: Timeout must be > 0")
	}
	if opts.MaxBodySize <= 0 {
		return nil, errors.New("pulse: MaxBodySize must be > 0")
	}
	if opts.Retries < 0 || opts.HostConcurrency < 0 || opts.RateLimit < 0 || opts.HostRateLimit < 0 ||
		opts.MaxHostErrors < 0 || opts.MaxRedirects < 0 || opts.EnrichWorkers < 0 || opts.BodyPreview < 0 {
		return nil, errors.New("pulse: negative option")
	}
	if opts.TechDetect && hooks.TechDetector == nil {
		return nil, errors.New("pulse: TechDetect needs Hooks.TechDetector (see pkg/pulse/tech)")
	}
	p := &Prober{opts: opts, hooks: hooks, active: map[*engine.Engine]struct{}{}}
	var err error
	if opts.Ports != "" {
		if p.ports, err = target.ParsePorts(opts.Ports); err != nil {
			return nil, fmt.Errorf("pulse: Ports: %w", err)
		}
	}
	if len(opts.Hashes) > 0 {
		if p.hashes, err = extract.ParseHashList(strings.Join(opts.Hashes, ",")); err != nil {
			return nil, fmt.Errorf("pulse: Hashes: %w", err)
		}
	}
	for _, m := range opts.Methods {
		if !httpguts.ValidHeaderFieldName(m) { // a method is an HTTP token
			return nil, fmt.Errorf("pulse: invalid method %q", m)
		}
	}
	switch {
	case hooks.Resolve != nil:
		p.resolver = hookResolver{hooks.Resolve, hooks.LookupCNAME}
	case hooks.DialContext != nil:
		// No resolver: names go to the caller's dialer unresolved.
	default:
		// The system configuration only: no public fallback servers.
		r := dns.New(dns.Options{Timeout: min(opts.Timeout, 5*time.Second)})
		p.resolver, p.closeDNS = r, r.Close
	}
	return p, nil
}

// Close releases the Prober's resources (its DNS sockets). Probe calls
// must have finished.
func (p *Prober) Close() error {
	if p.closeDNS != nil {
		p.closeDNS()
		p.closeDNS = nil
	}
	return nil
}

// hookResolver adapts Hooks.Resolve to the probe client's resolver.
type hookResolver struct {
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	cname  func(ctx context.Context, host string) ([]string, error)
}

func (h hookResolver) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return h.lookup(ctx, host)
}

func (h hookResolver) LookupCNAME(ctx context.Context, host string) ([]string, error) {
	if h.cname == nil {
		return nil, nil
	}
	return h.cname(ctx, host)
}

// run is one engine run over a target stream.
type run struct {
	eng    *engine.Engine
	client *probe.Client
	out    chan *output.Result
	done   chan struct{} // closed when the engine and the feeder are done
}

func (p *Prober) start(ctx context.Context, targets iter.Seq[string]) (*run, error) {
	o := p.opts
	keepAlive := len(p.ports) > 1 || len(o.Paths) > 1 || len(o.Methods) > 1 || o.Favicon || o.BothSchemes
	if o.KeepAlive != nil {
		keepAlive = *o.KeepAlive
	}
	maxRedirects := o.MaxRedirects
	follow, followHost := o.FollowRedirects, o.FollowHostRedirects
	if maxRedirects == 0 { // as -maxr 0: follow none
		follow, followHost = false, false
	}
	ua := o.UserAgent
	if ua == "" && o.Headers != nil {
		ua = o.Headers.Get("User-Agent")
	}
	var eng *engine.Engine
	popts := probe.Options{
		Timeout:             o.Timeout,
		Retries:             o.Retries,
		FollowRedirects:     follow,
		FollowHostRedirects: followHost,
		MaxRedirects:        maxRedirects,
		MaxBodySize:         o.MaxBodySize,
		Body:                o.Body,
		Headers:             o.Headers,
		UserAgent:           ua,
		Proxy:               o.Proxy,
		NoEnvProxy:          true,
		HTTP2:               o.HTTP2,
		Impersonate:         o.TLSImpersonate,
		LeaveDefaultPorts:   o.LeaveDefaultPorts,
		KeepAlive:           keepAlive,
		MaxIdleConns:        o.Concurrency * 2,
		SNI:                 o.SNI,
		Deny:                o.Deny,
		Resolver:            p.resolver,
		DialContext:         p.hooks.DialContext,
		BeforeAttempt:       func(ctx context.Context) error { return eng.BeforeAttempt(ctx) },
	}
	if allow := p.hooks.Allow; allow != nil {
		popts.Allow = func(ctx context.Context, u *url.URL, purpose string) error {
			return allow(ctx, u, Purpose(purpose))
		}
	}
	client, err := probe.New(popts)
	if err != nil {
		return nil, fmt.Errorf("pulse: %w", err)
	}
	cfg := engine.Config{
		Workers:            o.Concurrency,
		PerHostConcurrency: o.HostConcurrency,
		RateLimit:          o.RateLimit,
		PerHostRate:        o.HostRateLimit,
		MaxHostErrors:      o.MaxHostErrors,
		Ports:              p.ports,
		Paths:              o.Paths,
		Methods:            upper(o.Methods),
		BothSchemes:        o.BothSchemes,
		Dedupe:             o.Dedupe,
		IncludeFailed:      o.IncludeFailed,
		Hashes:             p.hashes,
		IncludeHeaders:     o.IncludeHeaders,
		IncludeBody:        o.IncludeBody,
		Favicon:            o.Favicon,
		Tech:               o.TechDetect,
		CDN:                o.CDN,
		Adaptive:           o.Adaptive,
		VHost:              o.VHost,
		Pipeline:           o.Pipeline,
		BodyPreview:        o.BodyPreview,
		CNAME:              o.CNAME,
		EnrichWorkers:      o.EnrichWorkers,
		KeepRaw:            o.KeepRaw,
		Discover: engine.DiscoverConfig{TLS: o.TLSProbe, CSP: o.CSPProbe, AnyScope: o.DiscoverAnyScope,
			MaxDepth: o.DiscoverDepth, MaxTargets: o.DiscoverMax},
		Logf: p.hooks.Logf,
	}
	if o.TechDetect {
		cfg.TechDetector = p.hooks.TechDetector
	}
	if allow := p.hooks.Allow; allow != nil {
		cfg.AllowDiscovered = func(ctx context.Context, host string) error {
			return allow(ctx, &url.URL{Host: host}, PurposeDiscovered)
		}
	}
	out := make(chan *output.Result, o.Concurrency)
	eng = engine.New(cfg, client, out)
	p.mu.Lock()
	p.active[eng] = struct{}{}
	p.mu.Unlock()

	r := &run{eng: eng, client: client, out: out, done: make(chan struct{})}
	lines := make(chan input.Line, o.Concurrency)
	go func() {
		defer close(lines)
		var i int64
		for t := range targets {
			select {
			case lines <- input.Line{Index: i, Text: t}:
				i++
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		eng.Run(ctx, ctx, lines)
		close(out)
		client.Close()
		p.mu.Lock()
		delete(p.active, eng)
		addStats(&p.total, eng)
		p.mu.Unlock()
		close(r.done)
	}()
	return r, nil
}

func upper(ms []string) []string {
	var out []string
	for _, m := range ms {
		out = append(out, strings.ToUpper(m))
	}
	return out
}

// Probe probes targets (hosts, host:port, URLs or CIDR ranges, one per
// element; empty strings and "#" comments are skipped) and yields results
// as they complete, in no particular order. The error is non-nil only for
// a setup error or when ctx ends before all targets were probed (then it
// is ctx.Err(), yielded once, last). Breaking out of the loop stops the
// run: in-flight probes are canceled and Probe returns once they have.
//
// Probe reads targets on its own goroutine and stops reading when the run
// ends; an iterator blocked forever inside a call keeps that goroutine.
// Concurrency and rate limits apply within one Probe call.
func (p *Prober) Probe(ctx context.Context, targets iter.Seq[string]) iter.Seq2[*Result, error] {
	return func(yield func(*Result, error) bool) {
		rctx, cancel := context.WithCancel(ctx)
		defer cancel()
		r, err := p.start(rctx, targets)
		if err != nil {
			yield(nil, err)
			return
		}
		stop := func() {
			cancel()
			for range r.out { // let the engine finish its sends
			}
			<-r.done
		}
		for res := range r.out {
			res.OnWritten = nil // resume accounting is a CLI concern
			if !yield(res, nil) {
				stop()
				return
			}
		}
		<-r.done
		if err := ctx.Err(); err != nil {
			yield(nil, err)
		}
	}
}

// ProbeChan is Probe over a channel of targets; the run ends when the
// channel is closed (or ctx ends).
func (p *Prober) ProbeChan(ctx context.Context, targets <-chan string) iter.Seq2[*Result, error] {
	return p.Probe(ctx, func(yield func(string) bool) {
		for {
			select {
			case t, ok := <-targets:
				if !ok || !yield(t) {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	})
}

// ErrNoResult is returned by ProbeOne when the probe produced no result:
// it failed and Options.IncludeFailed is off, or the target was skipped.
var ErrNoResult = errors.New("pulse: no result")

// ProbeOne probes a single target and returns its first result. A failed
// probe is a Result with Failed set and a nil error (when
// Options.IncludeFailed is on). If the options make several probes per
// target (Ports, Paths, Methods, BothSchemes), the others are canceled:
// use Probe to get them all.
func (p *Prober) ProbeOne(ctx context.Context, t string) (*Result, error) {
	t = strings.TrimSpace(t)
	if t == "" || strings.HasPrefix(t, "#") {
		return nil, errors.New("pulse: empty target")
	}
	if !target.IsCIDR(t) {
		if _, err := target.Parse(t); err != nil {
			return nil, fmt.Errorf("pulse: invalid target %q: %w", t, err)
		}
	}
	for res, err := range p.Probe(ctx, func(yield func(string) bool) { yield(t) }) {
		if err != nil {
			return nil, err
		}
		return res, nil
	}
	return nil, ErrNoResult
}

// Stats returns cumulative counters, including runs in progress.
func (p *Prober) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.total
	s.FailuresByClass = make(map[ErrorClass]int64, len(p.total.FailuresByClass))
	for k, v := range p.total.FailuresByClass {
		s.FailuresByClass[k] = v
	}
	for e := range p.active {
		addStats(&s, e)
	}
	return s
}

func addStats(s *Stats, e *engine.Engine) {
	es := &e.Stats
	s.Targets += es.Targets.Load()
	s.Probes += es.Tasks.Load()
	s.Requests += es.Requests.Load()
	s.Alive += es.Alive.Load()
	s.Failed += es.Failed.Load()
	s.Invalid += es.Invalid.Load()
	s.Duplicates += es.Duplicates.Load()
	s.Skipped += es.Skipped.Load()
	s.Discovered += es.Discovered.Load()
	if s.FailuresByClass == nil {
		s.FailuresByClass = map[ErrorClass]int64{}
	}
	for k, v := range es.ByClass() {
		s.FailuresByClass[k] += v
	}
}
