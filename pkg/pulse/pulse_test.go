package pulse_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/theLabXHQ/pulse/internal/cli"
	"github.com/theLabXHQ/pulse/pkg/pulse"
	"github.com/theLabXHQ/pulse/pkg/pulse/tech"
)

// countingServer is an httptest server that counts accepted connections.
type countingServer struct {
	*httptest.Server
	accepted atomic.Int64
	port     string
}

func newServer(t *testing.T, h http.Handler, useTLS bool, cert *tls.Certificate) *countingServer {
	t.Helper()
	cs := &countingServer{Server: httptest.NewUnstartedServer(h)}
	cs.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			cs.accepted.Add(1)
		}
	}
	if useTLS {
		if cert != nil {
			cs.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
		}
		cs.StartTLS()
	} else {
		cs.Start()
	}
	t.Cleanup(cs.Close)
	_, cs.port, _ = net.SplitHostPort(cs.Listener.Addr().String())
	return cs
}

// recordingDialer is an injected DialContext: it maps every name to
// 127.0.0.1 (no DNS) and records each address it is asked for.
type recordingDialer struct {
	mu    sync.Mutex
	addrs []string
}

func (d *recordingDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
}

func (d *recordingDialer) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.addrs)
}

func collect(t *testing.T, p *pulse.Prober, targets ...string) []*pulse.Result {
	t.Helper()
	var out []*pulse.Result
	for r, err := range p.Probe(context.Background(), slices.Values(targets)) {
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func waitEqual(t *testing.T, what string, got func() (int64, int64)) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		a, b := got()
		if a == b {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d != %d", what, a, b)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func siteHandler(blockedHits *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><head><title>Home</title><link rel="icon" href="/fav.ico"></head><body>hi</body></html>`))
		case "/fav.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write([]byte("\x00\x00\x01\x00icon"))
		case "/redir":
			http.Redirect(w, r, "/", http.StatusFound)
		case "/blocked": // triggers the -tls-impersonate retry on HTTPS
			blockedHits.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Access Denied"))
		default:
			http.NotFound(w, r)
		}
	})
}

// TestDialerSeesEveryConnection checks that every connection Pulse opens
// (requests, redirects, favicon, vhost, pipelining, uTLS retries) goes
// through Hooks.DialContext: the dialer's count equals the connections
// the servers accepted.
func TestDialerSeesEveryConnection(t *testing.T) {
	for _, mode := range []string{"resolve-hook", "passthrough"} {
		t.Run(mode, func(t *testing.T) {
			var plainBlocked, secureBlocked atomic.Int64
			plain := newServer(t, siteHandler(&plainBlocked), false, nil)
			secure := newServer(t, siteHandler(&secureBlocked), true, nil)
			var d recordingDialer
			var resolved atomic.Int64
			hooks := pulse.Hooks{DialContext: d.dial}
			if mode == "resolve-hook" {
				hooks.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
					resolved.Add(1)
					if !strings.HasSuffix(host, ".test") {
						return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
					}
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				}
			}
			opts := pulse.DefaultOptions()
			opts.Concurrency = 4
			opts.Paths = []string{"/", "/redir", "/blocked"}
			opts.FollowRedirects = true
			opts.Favicon = true
			opts.VHost = true
			opts.Pipeline = true
			opts.TLSImpersonate = true
			opts.RateLimit = 0
			p, err := pulse.New(opts, hooks)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			res := collect(t, p, "http://a.test:"+plain.port, "https://b.test:"+secure.port)
			if len(res) != 6 {
				t.Fatalf("got %d results, want 6", len(res))
			}
			for _, r := range res {
				if r.Failed {
					t.Fatalf("failed: %+v", r.Error)
				}
			}
			// The HTTPS block page is fetched once more, over uTLS (both
			// also get -vhost requests).
			if secureBlocked.Load()-plainBlocked.Load() != 1 {
				t.Errorf("/blocked hits: plain %d, https %d; want one more on https (uTLS retry)", plainBlocked.Load(), secureBlocked.Load())
			}
			waitEqual(t, "dials vs accepted connections", func() (int64, int64) {
				return int64(len(d.seen())), plain.accepted.Load() + secure.accepted.Load()
			})
			for _, a := range d.seen() {
				host, _, _ := net.SplitHostPort(a)
				want := "127.0.0.1"
				if mode == "passthrough" {
					want = ""
					if strings.HasSuffix(host, ".test") {
						want = host
					}
				}
				if host != want {
					t.Errorf("dialer got %q (mode %s)", a, mode)
				}
			}
			if mode == "resolve-hook" && resolved.Load() == 0 {
				t.Error("Resolve hook not used")
			}
			if s := p.Stats(); s.Alive != 6 || s.Requests == 0 || s.Failed != 0 {
				t.Errorf("stats %+v", s)
			}
		})
	}
}

// TestAllowBlocksRedirectBeforeConnecting: a redirect to a vetoed host is
// not followed and no connection is made to it.
func TestAllowBlocksRedirectBeforeConnecting(t *testing.T) {
	forbidden := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret"))
	}), false, nil)
	allowed := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://blocked.test:"+forbidden.port+"/secret", http.StatusFound)
	}), false, nil)

	var d recordingDialer
	type call struct {
		host    string
		purpose pulse.Purpose
	}
	var mu sync.Mutex
	var calls []call
	hooks := pulse.Hooks{
		DialContext: d.dial,
		Allow: func(ctx context.Context, u *url.URL, purpose pulse.Purpose) error {
			mu.Lock()
			calls = append(calls, call{u.Hostname(), purpose})
			mu.Unlock()
			if u.Hostname() == "blocked.test" {
				return fmt.Errorf("out of scope: %w", pulse.ErrDenied)
			}
			return nil
		},
	}
	opts := pulse.DefaultOptions()
	opts.FollowRedirects = true
	p, err := pulse.New(opts, hooks)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	r, err := p.ProbeOne(context.Background(), "http://ok.test:"+allowed.port+"/")
	if err != nil {
		t.Fatal(err)
	}
	if r.Failed || r.StatusCode != http.StatusFound || !slices.Contains(r.Warnings, "redirect_denied") {
		t.Errorf("result %+v", r)
	}
	if len(r.Chain) != 1 || !strings.Contains(r.Chain[0].Location, "blocked.test") {
		t.Errorf("chain %+v", r.Chain)
	}

	// A vetoed target fails as policy_denied without any connection.
	r, err = p.ProbeOne(context.Background(), "blocked.test:"+forbidden.port)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Failed || r.Error.Class != pulse.ClassPolicy {
		t.Errorf("vetoed target: %+v", r)
	}

	if n := forbidden.accepted.Load(); n != 0 {
		t.Errorf("the forbidden server accepted %d connections", n)
	}
	for _, a := range d.seen() {
		if strings.HasPrefix(a, "blocked.test") {
			t.Errorf("dialed %s", a)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(calls, call{"blocked.test", pulse.PurposeRedirect}) || !slices.Contains(calls, call{"ok.test", pulse.PurposeTarget}) {
		t.Errorf("Allow calls %+v", calls)
	}
}

func selfSignedCert(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestDiscoveryOffByDefaultAndVetoed: TLS discovery only runs when enabled
// and discovered names pass Allow before anything is sent to them.
func TestDiscoveryOffByDefaultAndVetoed(t *testing.T) {
	cert := selfSignedCert(t, "www.pulse.test", "api.pulse.test", "evil.pulse.test")
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<title>x</title>"))
	}), true, &cert)
	var d recordingDialer
	var vetoed atomic.Int64
	hooks := pulse.Hooks{
		DialContext: d.dial,
		Allow: func(ctx context.Context, u *url.URL, purpose pulse.Purpose) error {
			if u.Hostname() == "evil.pulse.test" {
				if purpose == pulse.PurposeDiscovered && u.Scheme == "" {
					vetoed.Add(1)
				}
				return pulse.ErrDenied
			}
			return nil
		},
	}
	run := func(discover bool) map[string]*pulse.Result {
		opts := pulse.DefaultOptions()
		opts.Ports = "https:" + srv.port
		opts.TLSProbe = discover
		p, err := pulse.New(opts, hooks)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		got := map[string]*pulse.Result{}
		for _, r := range collect(t, p, "www.pulse.test") {
			got[r.Host] = r
		}
		return got
	}
	if got := run(false); len(got) != 1 || got["www.pulse.test"] == nil {
		t.Fatalf("discovery must be off by default, got %v", got)
	}
	got := run(true)
	if len(got) != 2 || got["api.pulse.test"] == nil || got["api.pulse.test"].DiscoveredFrom != "tls:www.pulse.test" {
		t.Fatalf("got %v", got)
	}
	if vetoed.Load() != 1 {
		t.Errorf("evil.pulse.test vetoed %d times as discovered, want 1", vetoed.Load())
	}
	for _, a := range d.seen() {
		if strings.HasPrefix(a, "evil.") {
			t.Errorf("dialed %s", a)
		}
	}
}

// TestKeepRaw: in-process consumers get headers, body and TLS state, and
// none of it reaches the JSON record.
func TestKeepRaw(t *testing.T) {
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "1")
		_, _ = w.Write([]byte("raw body"))
	}), true, nil)
	opts := pulse.DefaultOptions()
	opts.KeepRaw = true
	p, err := pulse.New(opts, pulse.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r, err := p.ProbeOne(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if r.Raw == nil || string(r.Raw.Body) != "raw body" || r.Raw.Header.Get("X-Test") != "1" || r.Raw.TLS == nil {
		t.Fatalf("raw %+v", r.Raw)
	}
	b, _ := json.Marshal(r)
	if bytes.Contains(b, []byte("raw body")) || bytes.Contains(b, []byte("X-Test")) {
		t.Errorf("raw data serialized: %s", b)
	}
}

func TestOptionErrors(t *testing.T) {
	opts := pulse.DefaultOptions()
	opts.TechDetect = true
	if _, err := pulse.New(opts, pulse.Hooks{}); err == nil {
		t.Error("TechDetect without a detector must fail")
	}
	opts = pulse.DefaultOptions()
	opts.Ports = "ftp:21"
	if _, err := pulse.New(opts, pulse.Hooks{}); err == nil {
		t.Error("bad Ports must fail")
	}
	p, err := pulse.New(pulse.DefaultOptions(), pulse.Hooks{DialContext: (&recordingDialer{}).dial})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProbeOne(context.Background(), "http://exa mple/"); err == nil {
		t.Error("invalid target must fail")
	}
}

// TestBreakStopsRun: leaving the loop early cancels in-flight probes
// instead of waiting for slow servers, and leaks no goroutines.
func TestBreakStopsRun(t *testing.T) {
	release := make(chan struct{})
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fast" {
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}), false, nil)
	defer close(release)
	before := runtime.NumGoroutine()
	opts := pulse.DefaultOptions()
	opts.Paths = []string{"/fast", "/slow1", "/slow2", "/slow3"}
	opts.Timeout = 30 * time.Second
	p, err := pulse.New(opts, pulse.Hooks{DialContext: (&recordingDialer{}).dial})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for r, err := range p.Probe(context.Background(), slices.Values([]string{srv.URL})) {
		if err != nil || r.Path != "/fast" {
			t.Fatalf("%v %+v", err, r)
		}
		break
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("break took %v", el)
	}
	_ = p.Close()
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		buf := make([]byte, 1<<20)
		t.Errorf("goroutines: %d before, %d after\n%s", before, n, buf[:runtime.Stack(buf, true)])
	}
}

func TestContextCancelYieldsError(t *testing.T) {
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}), false, nil)
	opts := pulse.DefaultOptions()
	p, err := pulse.New(opts, pulse.Hooks{DialContext: (&recordingDialer{}).dial})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var last error
	for _, err := range p.Probe(ctx, slices.Values([]string{srv.URL})) {
		last = err
	}
	if !errors.Is(last, context.DeadlineExceeded) {
		t.Errorf("got %v", last)
	}
}

var (
	reTimestamp = regexp.MustCompile(`"timestamp":"[^"]*"`)
	reTiming    = regexp.MustCompile(`"timing":\{[^}]*\}`)
	reReused    = regexp.MustCompile(`,"conn_reused":true`)
)

func normalize(jsonl string) []string {
	jsonl = reTimestamp.ReplaceAllString(jsonl, `"timestamp":"T"`)
	jsonl = reTiming.ReplaceAllString(jsonl, `"timing":{}`)
	jsonl = reReused.ReplaceAllString(jsonl, "")
	lines := strings.Split(strings.TrimSpace(jsonl), "\n")
	slices.Sort(lines)
	return lines
}

// TestMatchesCLIJSON: the library's records, JSON-encoded, equal the pulse
// command's -json output for the same targets and settings.
func TestMatchesCLIJSON(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Date"] = nil
		switch r.URL.Path {
		case "/":
			w.Header().Set("Server", "nginx/1.25.3")
			w.Header().Set("X-Powered-By", "PHP/8.1.2")
			_, _ = w.Write([]byte(`<html><head><title>Parity</title><meta name="generator" content="WordPress 6.4.2">` +
				`<link rel="icon" href="/i.ico"></head><body>a b c</body></html>`))
		case "/i.ico":
			_, _ = w.Write([]byte("\x00\x00\x01\x00ico"))
		case "/redir":
			http.Redirect(w, r, "/", http.StatusMovedPermanently)
		default:
			http.NotFound(w, r)
		}
	})
	plain := newServer(t, h, false, nil)
	secure := newServer(t, h, true, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + ln.Addr().String()
	_ = ln.Close()
	targets := []string{plain.URL, secure.URL, closed}

	var stdout, stderr bytes.Buffer
	args := []string{"-j", "-silent", "-nc", "-probe", "-rl", "0", "-path", "/,/redir,/missing", "-fr",
		"-td", "-favicon", "-hash", "md5,mmh3", "-irh", "-bp=30", "-timeout", "5s"}
	for _, u := range targets {
		args = append(args, "-u", u)
	}
	if code := cli.Main(args, cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}); code != 0 {
		t.Fatalf("cli exit %d: %s", code, stderr.String())
	}

	opts := pulse.DefaultOptions()
	opts.RateLimit = 0
	opts.Paths = []string{"/", "/redir", "/missing"}
	opts.FollowRedirects = true
	opts.TechDetect = true
	opts.Favicon = true
	opts.Hashes = []string{"md5", "mmh3"}
	opts.IncludeHeaders = true
	opts.BodyPreview = 30
	opts.Timeout = 5 * time.Second
	p, err := pulse.New(opts, pulse.Hooks{TechDetector: tech.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var lib bytes.Buffer
	enc := json.NewEncoder(&lib)
	enc.SetEscapeHTML(false)
	for _, r := range collect(t, p, targets...) {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	got, want := normalize(lib.String()), normalize(stdout.String())
	if len(want) != 9 || !slices.Contains(want, want[0]) {
		t.Fatalf("unexpected CLI output:\n%s", stdout.String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("library JSON differs from CLI JSON\n lib:\n%s\n cli:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestNoTechDependency proves that programs importing pkg/pulse do not
// link the Wappalyzer-derived code and data (internal/tech) nor upstream
// wappalyzergo, while pkg/pulse/tech does.
func TestNoTechDependency(t *testing.T) {
	gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(gobin); err != nil {
		if gobin, err = exec.LookPath("go"); err != nil {
			t.Skip("go command not found")
		}
	}
	deps := func(pkg string) []string {
		out, err := exec.Command(gobin, "list", "-deps", pkg).Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		return strings.Fields(string(out))
	}
	forbidden := func(dep string) bool {
		return dep == "github.com/theLabXHQ/pulse/internal/tech" ||
			dep == "github.com/theLabXHQ/pulse/internal/techdetect" ||
			strings.HasPrefix(dep, "github.com/projectdiscovery/wappalyzergo")
	}
	for _, dep := range deps("github.com/theLabXHQ/pulse/pkg/pulse") {
		if forbidden(dep) {
			t.Errorf("pkg/pulse depends on %s", dep)
		}
	}
	if !slices.ContainsFunc(deps("github.com/theLabXHQ/pulse/pkg/pulse/tech"), forbidden) {
		t.Error("pkg/pulse/tech should depend on internal/tech (is the check broken?)")
	}
}

// TestDialerDenialIsPolicy: a dialer refusing with ErrDenied yields
// policy_denied, not a connection error.
func TestDialerDenialIsPolicy(t *testing.T) {
	deny := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, fmt.Errorf("scope guard: %s: %w", addr, pulse.ErrDenied)
	}
	p, err := pulse.New(pulse.DefaultOptions(), pulse.Hooks{DialContext: deny})
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.ProbeOne(context.Background(), "http://denied.test:8080")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Failed || r.Error.Class != pulse.ClassPolicy || len(r.Attempts) > 1 {
		t.Errorf("%+v %+v", r, r.Error)
	}
}
