package cli

import (
	"flag"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata golden files")

// goldenServers starts a plain and a TLS loopback server with the same
// handler, plus a closed port, for TestJSONGolden.
func goldenServers(t *testing.T) (plain, tlsURL string, closedPort int) {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Date"] = nil // keep header hashes stable
		switch r.URL.Path {
		case "/":
			w.Header().Set("Server", "nginx/1.25.3")
			w.Header().Set("X-Powered-By", "PHP/8.1.2")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><title>Golden  Page</title>` +
				`<meta name="generator" content="WordPress 6.4.2">` +
				`<link rel="icon" href="/static/fav.ico"></head>` +
				`<body>hello world<br>line two</body></html>`))
		case "/static/fav.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write([]byte("\x00\x00\x01\x00golden-icon-bytes"))
		case "/redir":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			_, _ = w.Write([]byte("final page"))
		default:
			http.NotFound(w, r)
		}
	})
	p := httptest.NewServer(h)
	t.Cleanup(p.Close)
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort = ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p.URL, s.URL, closedPort
}

var (
	reTimestamp = regexp.MustCompile(`"timestamp":"[^"]*"`)
	reTiming    = regexp.MustCompile(`"timing":\{[^}]*\}`)
	reReused    = regexp.MustCompile(`,"conn_reused":true`)
)

// normalizeGolden replaces run-specific values (time, ports) in output so
// output can be compared byte for byte across runs.
func normalizeGolden(out string, ports map[int]string) string {
	out = reTimestamp.ReplaceAllString(out, `"timestamp":"T"`)
	out = reTiming.ReplaceAllString(out, `"timing":{}`)
	out = reReused.ReplaceAllString(out, "")
	for p, name := range ports {
		ps := strconv.Itoa(p)
		out = strings.ReplaceAll(out, ":"+ps, ":"+name)
		out = strings.ReplaceAll(out, `"port":`+ps, `"port":"`+name+`"`)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	slices.Sort(lines)
	return strings.Join(lines, "\n") + "\n"
}

// TestJSONGolden pins the CLI's JSONL output for a fixed loopback setup,
// so refactors (e.g. the pkg/pulse library API) cannot change it.
// Regenerate with: go test ./internal/cli -run TestJSONGolden -update
func TestJSONGolden(t *testing.T) {
	plain, tlsURL, closed := goldenServers(t)
	ports := map[int]string{}
	for i, u := range []string{plain, tlsURL} {
		_, ps, _ := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://"))
		p, _ := strconv.Atoi(ps)
		ports[p] = []string{"PLAIN", "TLS"}[i]
	}
	ports[closed] = "CLOSED"
	cases := []struct {
		name string
		args []string
	}{
		{"basic", []string{"-path", "/,/redir,/missing", "-probe"}},
		{"enriched", []string{"-path", "/,/redir", "-fr", "-td", "-favicon", "-hash", "md5,mmh3", "-irh", "-bp=20", "-ep", "url"}},
		{"text", []string{"-nojson", "-path", "/,/redir", "-sc", "-title", "-server", "-td", "-cl", "-ct", "-location", "-favicon", "-hv", "-tls", "-ip", "-cdn", "-wc", "-lc"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out syncBuf
			args := []string{"-u", plain, "-u", tlsURL, "-u", "http://127.0.0.1:" + strconv.Itoa(closed),
				"-silent", "-nc", "-t", "1", "-rl", "0", "-timeout", "5s"}
			if c.args[0] == "-nojson" {
				args = append(args, c.args[1:]...)
			} else {
				args = append(append(args, "-j"), c.args...)
			}
			code, stderr := run(t, args, &out, nil)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			got := normalizeGolden(out.String(), ports)
			ext := ".jsonl"
			if c.args[0] == "-nojson" {
				ext = ".txt"
			}
			path := filepath.Join("testdata", "golden_"+c.name+ext)
			if *updateGolden {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("JSONL output changed.\n got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
