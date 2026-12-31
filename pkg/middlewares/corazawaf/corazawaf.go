package corazawaf

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/ip"
	"github.com/traefik/traefik/v3/pkg/middlewares"
)

const (
	typeName           = "CorazaWAF"
	defaultMaxBodySize = 1 << 20   // 1 MiB
	maxInMemoryBody    = 128 << 10 // 128 KiB, as in @coraza.conf-recommended
)

// corazaWAF is the middleware handler.
type corazaWAF struct {
	next        http.Handler
	waf         coraza.WAF
	inspectResp bool
	ipStrategy  ip.Strategy // nil when not configured.
	name        string
	logger      zerolog.Logger
}

// New builds a new Coraza WAF middleware.
// The WAF instance is initialised once and shared across requests; transactions are per-request.
func New(ctx context.Context, next http.Handler, config dynamic.CorazaWAF, middlewareName string) (http.Handler, error) {
	logger := middlewares.GetLogger(ctx, middlewareName, typeName)
	logger.Debug().Msg("Creating middleware")

	cfg := coraza.NewWAFConfig().
		WithRequestBodyAccess()

	if config.InspectResponseBody {
		cfg = cfg.WithResponseBodyAccess()
	}

	maxBodySize := int64(defaultMaxBodySize)
	if config.MaxBodySize > 0 {
		maxBodySize = config.MaxBodySize
	}

	if config.UseOWASPCRS {
		// compositeFS routes absolute OS paths to the real filesystem and
		// everything else (CRS @ paths) to the embedded CRS. This lets
		// RulesFiles with absolute paths coexist with CRS includes.
		cfg = cfg.WithRootFS(newCompositeFS(coreruleset.FS))

		// Load order:
		//   1. @coraza.conf-recommended  — base Coraza config (sets DetectionOnly, body parsers, etc.)
		//   2. @crs-setup.conf.example   — CRS defaults (paranoia level, etc.)
		//   3. MaxBodySize               — default for SecRequestBodyLimit
		//   4. User Directives           — override engine mode, body limits, CRS tuning variables
		//   5. @owasp_crs/*.conf         — all CRS rules
		//   6. User RulesFiles           — site-specific rules, exclusions, overrides
		cfg = cfg.WithDirectives("Include @coraza.conf-recommended")
		cfg = cfg.WithDirectives("Include @crs-setup.conf.example")
	}

	// Set as directives, because the WithRequestBodyLimit option would override SecRequestBodyLimit.
	cfg = cfg.WithDirectives(fmt.Sprintf("SecRequestBodyLimit %d\nSecRequestBodyInMemoryLimit %d",
		maxBodySize, min(maxBodySize, maxInMemoryBody)))

	for _, d := range config.Directives {
		cfg = cfg.WithDirectives(d)
	}

	if config.UseOWASPCRS {
		cfg = cfg.WithDirectives("Include @owasp_crs/*.conf")
	}

	for _, f := range config.RulesFiles {
		cfg = cfg.WithDirectivesFromFile(f)
	}

	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("corazawaf: failed to initialise WAF: %w", err)
	}

	var ipStrategy ip.Strategy
	if config.IPStrategy != nil {
		ipStrategy, err = config.IPStrategy.Get()
		if err != nil {
			return nil, fmt.Errorf("corazawaf: invalid ipStrategy: %w", err)
		}
	}

	return &corazaWAF{
		next:        next,
		waf:         waf,
		inspectResp: config.InspectResponseBody,
		ipStrategy:  ipStrategy,
		name:        middlewareName,
		logger:      *logger,
	}, nil
}

// compositeFS merges the embedded CRS filesystem with the OS filesystem.
//
// Routing rules:
//   - Absolute path containing '@' (e.g. /some/dir/@owasp_crs/rule.conf):
//     the prefix up to '@' is stripped and the remainder is served from the
//     CRS FS. This mirrors the wrapFS in coraza-coreruleset and handles the
//     case where Coraza prepends currentDir to an @-relative Include path.
//   - Absolute path without '@' (e.g. /etc/coraza/custom.conf):
//     served from the real OS filesystem, enabling ConfigMap-mounted rule files.
//   - Relative path (e.g. @owasp_crs/REQUEST-911.conf):
//     served from the CRS FS.
type compositeFS struct {
	crs fs.FS
}

func newCompositeFS(crsFS fs.FS) compositeFS {
	return compositeFS{crs: crsFS}
}

func (c compositeFS) Open(name string) (fs.File, error) {
	if filepath.IsAbs(name) {
		if idx := strings.Index(name, "@"); idx >= 0 {
			return c.crs.Open(name[idx:])
		}
		return os.Open(name)
	}
	return c.crs.Open(name)
}

// ReadFile is called by Coraza's parser via fs.ReadFile(root, path).
// Implementing ReadFileFS avoids the Open+read round-trip and ensures the
// CRS wrapFS.ReadFile path (which handles the @ stripping) is used.
func (c compositeFS) ReadFile(name string) ([]byte, error) {
	if filepath.IsAbs(name) {
		if idx := strings.Index(name, "@"); idx >= 0 {
			name = name[idx:]
		} else {
			return os.ReadFile(name)
		}
	}
	type readFiler interface{ ReadFile(string) ([]byte, error) }
	if rf, ok := c.crs.(readFiler); ok {
		return rf.ReadFile(name)
	}
	f, err := c.crs.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// Glob is used by Coraza for patterns like @owasp_crs/*.conf.
// Absolute patterns without '@' are globbed against the OS filesystem.
func (c compositeFS) Glob(pattern string) ([]string, error) {
	if filepath.IsAbs(pattern) {
		if idx := strings.Index(pattern, "@"); idx >= 0 {
			pattern = pattern[idx:]
		} else {
			return filepath.Glob(pattern)
		}
	}
	return fs.Glob(c.crs, pattern)
}

// logDecision writes one line for a request that the WAF blocked, or would have blocked in
// DetectionOnly mode, with the rules that led to it. Matches on other requests are logged at debug.
func (c *corazaWAF) logDecision(req *http.Request, tx types.Transaction) {
	msg, ev := "WAF: request blocked", c.logger.Warn()
	it := tx.Interruption()
	if it == nil {
		// Not part of Coraza's public interface yet.
		if d, ok := tx.(interface{ DetectionOnlyInterruption() *types.Interruption }); ok {
			it = d.DetectionOnlyInterruption()
		}
		msg = "WAF: request would be blocked"
	}
	if it == nil {
		msg, ev = "WAF: rules matched, request allowed", c.logger.Debug()
	}
	if !ev.Enabled() {
		return
	}

	var clientIP string
	var reasons []string
	for _, m := range tx.MatchedRules() {
		// Skip nolog rules, such as the CRS set-up rules.
		if l, ok := m.(interface{ Log() bool }); ok && !l.Log() {
			continue
		}
		clientIP = m.ClientIPAddress()
		if it != nil && m.Rule().ID() == it.RuleID {
			ev = ev.Int("rule_id", it.RuleID).Str("verdict", m.Message())
			if d := m.Data(); d != "" {
				ev = ev.Str("data", shorten(d))
			}
			continue
		}
		reasons = append(reasons, strings.TrimSpace(fmt.Sprintf("%d %s: %s", m.Rule().ID(), m.Message(), shorten(m.Data()))))
	}
	if it == nil && len(reasons) == 0 {
		return
	}

	ev.Str("client_ip", clientIP).
		Str("method", req.Method).
		Str("host", req.Host).
		Str("uri", shorten(req.URL.RequestURI())).
		Strs("reasons", reasons).
		Msg(msg)
}

// shorten limits request data in the log, which can be long, binary or private.
func shorten(s string) string {
	const limit = 100
	s = strings.ToValidUTF8(s, "?")
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "..."
	}
	return s
}

func (c *corazaWAF) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	tx := c.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		c.logDecision(req, tx)
		if err := tx.Close(); err != nil {
			log.Ctx(req.Context()).Warn().Err(err).Str("middleware", c.name).Msg("corazawaf: error closing transaction")
		}
	}()

	// Phase 1 — connection + URI.
	host, port := c.clientAddr(req)
	tx.ProcessConnection(host, port, req.Host, 0)

	proto := "HTTP/1.1"
	if req.Proto != "" {
		proto = req.Proto
	}
	tx.ProcessURI(req.URL.String(), req.Method, proto)

	// Phase 1 — request headers.
	tx.AddRequestHeader("Host", req.Host)
	for key, vals := range req.Header {
		for _, v := range vals {
			tx.AddRequestHeader(key, v)
		}
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		writeInterruption(rw, it)
		return
	}

	// Phase 2 — request body.
	if req.Body != nil && req.Body != http.NoBody {
		// Coraza reads up to SecRequestBodyLimit bytes, or nothing when it doesn't inspect the
		// body. At the limit, SecRequestBodyLimitAction either rejects the request or has the
		// rules run on the part read so far.
		var inspected bytes.Buffer
		it, _, err := tx.ReadRequestBodyFrom(io.TeeReader(req.Body, &inspected))
		// Give the next handler the whole body: the part Coraza read, then the rest. It is a copy
		// because the proxy can still be reading it when the transaction, and its buffer, are closed.
		req.Body = &replayedBody{Reader: io.MultiReader(&inspected, req.Body), Closer: req.Body}
		if err != nil {
			log.Ctx(req.Context()).Warn().Err(err).Str("middleware", c.name).Msg("corazawaf: error reading request body")
		} else if it != nil {
			writeInterruption(rw, it)
			return
		}
	}

	// Does nothing when the rules already ran on a partial body.
	if it, err := tx.ProcessRequestBody(); err != nil {
		log.Ctx(req.Context()).Warn().Err(err).Str("middleware", c.name).Msg("corazawaf: error processing request body")
	} else if it != nil {
		writeInterruption(rw, it)
		return
	}

	// Phase 3/4 — response (optional).
	if !c.inspectResp {
		c.next.ServeHTTP(rw, req)
		return
	}

	// Phases 3 and 4 run in the interceptor while the response is written.
	interceptor := newResponseInterceptor(rw, tx, proto)
	c.next.ServeHTTP(interceptor, req)
	if err := interceptor.finish(); err != nil {
		log.Ctx(req.Context()).Warn().Err(err).Str("middleware", c.name).Msg("corazawaf: error processing response")
	}
}

// replayedBody is a request body whose start has already been read.
type replayedBody struct {
	io.Reader
	io.Closer
}

// writeInterruption sends the interruption status, or 403 when the rule sets none.
func writeInterruption(rw http.ResponseWriter, it *types.Interruption) {
	status := it.Status
	if status == 0 {
		status = http.StatusForbidden
	}
	http.Error(rw, http.StatusText(status), status)
}

// clientAddr returns the client IP and port to report to Coraza.
// The port is 0 when the IP comes from the IP strategy, as the port of that client is unknown.
func (c *corazaWAF) clientAddr(req *http.Request) (string, int) {
	if c.ipStrategy != nil {
		if clientIP := c.ipStrategy.GetIP(req); net.ParseIP(clientIP) != nil {
			return clientIP, 0
		}
	}

	return splitHostPort(req.RemoteAddr)
}

// splitHostPort splits "host:port" into (host, port int). Returns (addr, 0) on error.
func splitHostPort(addr string) (string, int) {
	if i := strings.LastIndex(addr, ":"); i > 0 {
		port := 0
		fmt.Sscanf(addr[i+1:], "%d", &port)
		return addr[:i], port
	}
	return addr, 0
}
