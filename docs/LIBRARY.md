# Using Pulse as a Go library

`github.com/theLabXHQ/pulse/pkg/pulse` runs the same probing engine as the
`pulse` command inside your program and returns `pulse.v1` records
([SCHEMA.md](SCHEMA.md)) as Go values. It is built for tools that embed
probing — vulnerability scanners, asset inventories — and lets the caller
own every network decision.

```go
import "github.com/theLabXHQ/pulse/pkg/pulse"

opts := pulse.DefaultOptions()          // the CLI's defaults
opts.Paths = []string{"/", "/admin"}
opts.FollowRedirects = true
opts.KeepRaw = true                     // Result.Raw: headers, body, TLS state

p, err := pulse.New(opts, pulse.Hooks{
    DialContext: guard.DialContext,     // every TCP connection
    Allow: func(ctx context.Context, u *url.URL, why pulse.Purpose) error {
        if !scope.Contains(u.Hostname()) {
            return pulse.ErrDenied      // reported as policy_denied
        }
        return nil
    },
})
if err != nil { ... }
defer p.Close()

for r, err := range p.Probe(ctx, slices.Values(targets)) {
    if err != nil { ... }               // only setup errors or ctx.Err(), last
    if r.Failed {
        log.Println(r.Input, r.Error.Class)
        continue
    }
    fmt.Println(r.URL, r.StatusCode, r.Title)
}
```

## API

| | |
|---|---|
| `DefaultOptions() Options` | the CLI's defaults (50 workers, 8 per host, 150 req/s, 10s timeout, 1 MiB bodies, failed probes included, CDN check on, discovery off) |
| `New(Options, Hooks) (*Prober, error)` | validate and create; a Prober is safe for concurrent use |
| `(*Prober) Probe(ctx, iter.Seq[string]) iter.Seq2[*Result, error]` | probe a stream of targets; results arrive as they complete |
| `(*Prober) ProbeChan(ctx, <-chan string) iter.Seq2[*Result, error]` | the same over a channel |
| `(*Prober) ProbeOne(ctx, string) (*Result, error)` | the first result for one target |
| `(*Prober) Stats() Stats` | cumulative counters: targets, probes, requests, alive, failed, failures by class |
| `(*Prober) Close() error` | release DNS sockets |

Targets are what the CLI accepts on a line: `host`, `host:port`, URLs and
CIDR ranges. Empty strings and `#` comments are skipped; invalid ones are
counted in `Stats().Invalid` and reported through `Hooks.Logf`.

`Result` is the CLI's record type (a type alias), so
`json.NewEncoder(w)` with `SetEscapeHTML(false)` writes exactly the lines
`pulse -j` writes; a test (`TestMatchesCLIJSON`) holds the two together.
`Result.Raw` is never serialized.

Breaking out of the `Probe` loop cancels the probes in flight and returns
once they have stopped. Concurrency and rate limits apply within one
`Probe` call: to apply them across many targets, pass them all to one
call rather than calling `ProbeOne` for each.

## Network control

| Hook | Effect |
|---|---|
| `DialContext` | opens **every** TCP connection: requests, redirect hops, favicon/vhost fetches, the pipelining check, `-unsafe`-style raw requests, uTLS impersonation retries and connections to `Options.Proxy` |
| `Resolve` | replaces Pulse's resolver; Pulse dials the returned addresses (up to 4, Happy Eyeballs) through `DialContext`. Not cached by Pulse |
| `LookupCNAME` | CNAME chains for `Options.CNAME` when `Resolve` is set |
| `Allow` | asked before anything is sent to a URL — each scheme attempt of a target (`PurposeTarget`), each redirect hop (`PurposeRedirect`), favicon (`PurposeFavicon`), vhost (`PurposeVHost`) and pipelining (`PurposePipeline`) checks, and each host found by TLS/CSP discovery (`PurposeDiscovered`, URL with only `Host`). A denied target fails with `policy_denied`; a denied redirect is not followed (the 3xx is the result, warning `redirect_denied`) |

Resolution modes:

- `Resolve` set: it answers every lookup; nothing else resolves.
- `DialContext` set, `Resolve` nil: Pulse resolves nothing; your dialer
  receives `host:port` and resolves (and vets) the name itself.
- neither: Pulse's caching resolver with the **system** configuration.
  Unlike the CLI it never falls back to public resolvers.

Errors your hooks return can wrap `pulse.ErrDenied` to be reported as
`policy_denied`. DNS errors should be `*net.DNSError` to be classified as
`dns_nxdomain` / `dns_timeout` / `dns_error`.

Pulse sends no telemetry. Environment proxy variables are ignored; set
`Options.Proxy`. Discovery (`TLSProbe`, `CSPProbe`) is off unless enabled,
and stays within the source's registrable domain unless
`DiscoverAnyScope` is set.

## Technology detection

`pkg/pulse` does not link the Wappalyzer fingerprints (`internal/tech`):
the code is MIT, but the fingerprint data comes from Wappalyzer forks,
some GPL-licensed. Tech detection is pluggable through
`Hooks.TechDetector`; the opt-in package `pkg/pulse/tech` provides the
CLI's detector:

```go
import "github.com/theLabXHQ/pulse/pkg/pulse/tech"

opts.TechDetect = true
p, err := pulse.New(opts, pulse.Hooks{TechDetector: tech.New()})
```

`TestNoTechDependency` checks with `go list -deps` that `pkg/pulse` does not
depend on `internal/tech`, `internal/techdetect` or
`github.com/projectdiscovery/wappalyzergo`.

## Not available in the library

Resume files, stored responses (`-sr`), matchers/filters and DSL
expressions, `-e`/`-ec` exclusions, ASN lookups, input formats (Burp) and
raw request files are CLI features. Filter results in your own code, and
use `Options.Deny` or your dialer for address policy.
