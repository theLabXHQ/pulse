package pulse_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"

	"github.com/theLabXHQ/pulse/pkg/pulse"
)

// Probe a few targets with a caller-owned dialer and scope check.
func Example() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "demo")
		fmt.Fprint(w, "<title>Hello</title>")
	}))
	defer srv.Close()

	var dialer net.Dialer
	hooks := pulse.Hooks{
		// Every TCP connection goes through here (a scope guard, a proxy...).
		DialContext: dialer.DialContext,
		// Asked before anything is sent to a URL.
		Allow: func(ctx context.Context, u *url.URL, purpose pulse.Purpose) error {
			if u.Hostname() != "127.0.0.1" {
				return pulse.ErrDenied
			}
			return nil
		},
	}
	opts := pulse.DefaultOptions()
	opts.Concurrency = 1
	p, err := pulse.New(opts, hooks)
	if err != nil {
		panic(err)
	}
	defer p.Close()

	targets := []string{srv.URL, "http://out-of-scope.example/"}
	for r, err := range p.Probe(context.Background(), slices.Values(targets)) {
		if err != nil {
			panic(err)
		}
		if r.Failed {
			fmt.Println(r.Input, r.Error.Class)
			continue
		}
		fmt.Println(r.StatusCode, r.Title, r.WebServer)
	}
	// Unordered output:
	// 200 Hello demo
	// http://out-of-scope.example/ policy_denied
}

// ProbeOne returns the first result for one target.
func ExampleProber_ProbeOne() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/home", http.StatusFound)
	}))
	defer srv.Close()

	opts := pulse.DefaultOptions()
	opts.KeepRaw = true // Result.Raw: headers, body and TLS state
	p, err := pulse.New(opts, pulse.Hooks{})
	if err != nil {
		panic(err)
	}
	defer p.Close()
	r, err := p.ProbeOne(context.Background(), srv.URL)
	if err != nil {
		panic(err)
	}
	fmt.Println(r.StatusCode, r.Location, r.Raw.Header.Get("Location"))
	// Output: 302 /home /home
}
