package corazawaf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

// blockSecretRule denies any inspected response body that contains "secret".
const blockSecretRule = `SecRule RESPONSE_BODY "@contains secret" "id:9000001,phase:4,deny,status:403,log"`

func newTestWAF(t *testing.T, next http.Handler, directives ...string) http.Handler {
	t.Helper()

	handler, err := New(context.Background(), next, dynamic.CorazaWAF{
		InspectResponseBody: true,
		Directives: append([]string{
			"SecRuleEngine On",
			"SecResponseBodyAccess On",
			"SecResponseBodyMimeType text/plain text/html application/json",
		}, directives...),
	}, "test")
	require.NoError(t, err)

	return handler
}

func TestCorazaWAF_WebSocketUpgrade(t *testing.T) {
	upgrader := websocket.Upgrader{}
	backend := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		conn, err := upgrader.Upgrade(rw, req, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		messageType, message, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.WriteMessage(messageType, message)
	}))
	t.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	require.NoError(t, err)

	frontend := httptest.NewServer(newTestWAF(t, httputil.NewSingleHostReverseProxy(backendURL), blockSecretRule))
	t.Cleanup(frontend.Close)

	conn, res, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(frontend.URL, "http"), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	assert.Equal(t, http.StatusSwitchingProtocols, res.StatusCode)

	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte("hello")))
	_, message, err := conn.ReadMessage()
	require.NoError(t, err)
	assert.Equal(t, "hello", string(message))
}

func TestCorazaWAF_StreamsResponseThatIsNotInspected(t *testing.T) {
	release := make(chan struct{})
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/event-stream")
		_, _ = rw.Write([]byte("data: first\n\n"))
		rw.(http.Flusher).Flush()

		// Hold the response open until the client has the first event.
		<-release
		_, _ = rw.Write([]byte("data: second\n\n"))
	})

	frontend := httptest.NewServer(newTestWAF(t, next, blockSecretRule))
	t.Cleanup(frontend.Close)
	t.Cleanup(func() { close(release) })

	res, err := http.Get(frontend.URL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })

	lines := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(res.Body).ReadString('\n')
		lines <- line
	}()

	select {
	case line := <-lines:
		assert.Equal(t, "data: first\n", line)
	case <-time.After(5 * time.Second):
		t.Fatal("the first event was not flushed before the response completed")
	}
}

func TestCorazaWAF_BlocksInspectedResponseBody(t *testing.T) {
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/html")
		rw.Header().Set("X-Upstream", "leaked")
		_, _ = rw.Write([]byte("<p>the secret value</p>"))
	})

	rec := httptest.NewRecorder()
	newTestWAF(t, next, blockSecretRule).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Empty(t, rec.Header().Get("X-Upstream"))
	assert.NotContains(t, rec.Body.String(), "secret")
}

func TestCorazaWAF_PassesInspectedResponseBody(t *testing.T) {
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusCreated)
		_, _ = rw.Write([]byte(`{"status":`))
		_, _ = rw.Write([]byte(`"ok"}`))
	})

	rec := httptest.NewRecorder()
	newTestWAF(t, next, blockSecretRule).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusCreated, rec.Code)
	assert.JSONEq(t, `{"status":"ok"}`, rec.Body.String())
}

func TestCorazaWAF_PassesBodyAboveLimitWithProcessPartial(t *testing.T) {
	body := strings.Repeat("a", 64*1024)
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		for chunk := range 16 {
			_, _ = rw.Write([]byte(body[chunk*4096 : (chunk+1)*4096]))
		}
	})

	rec := httptest.NewRecorder()
	handler := newTestWAF(t, next, blockSecretRule,
		"SecResponseBodyLimit 1024",
		"SecResponseBodyLimitAction ProcessPartial",
	)
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, body, rec.Body.String())
}

func TestCorazaWAF_SendsStatusForEmptyResponse(t *testing.T) {
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	})

	frontend := httptest.NewServer(newTestWAF(t, next))
	t.Cleanup(frontend.Close)

	res, err := http.Get(frontend.URL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })

	assert.Equal(t, http.StatusNoContent, res.StatusCode)
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	assert.Empty(t, body)
}

func TestCorazaWAF_RejectsBodyAboveLimit(t *testing.T) {
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		_, _ = rw.Write([]byte(strings.Repeat("a", 4096)))
	})

	rec := httptest.NewRecorder()
	handler := newTestWAF(t, next,
		"SecResponseBodyLimit 1024",
		"SecResponseBodyLimitAction Reject",
	)
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "aaaa")
}

func TestCorazaWAF_ClientIP(t *testing.T) {
	const (
		remoteAddr = "10.0.1.229:41234"
		remoteIP   = "10.0.1.229"
	)

	testCases := []struct {
		desc       string
		ipStrategy *dynamic.IPStrategy
		xff        string
		expected   string
	}{
		{
			desc:     "no strategy ignores X-Forwarded-For",
			xff:      "203.0.113.7",
			expected: remoteIP,
		},
		{
			desc:       "depth selects the forwarded IP",
			ipStrategy: &dynamic.IPStrategy{Depth: 1},
			xff:        "203.0.113.7",
			expected:   "203.0.113.7",
		},
		{
			desc:       "depth ignores a spoofed first entry",
			ipStrategy: &dynamic.IPStrategy{Depth: 1},
			xff:        "127.0.0.1, 203.0.113.7",
			expected:   "203.0.113.7",
		},
		{
			desc:       "depth selects an IPv6 address",
			ipStrategy: &dynamic.IPStrategy{Depth: 1},
			xff:        "2001:db8::7",
			expected:   "2001:db8::7",
		},
		{
			desc:       "excludedIPs skips the known proxies",
			ipStrategy: &dynamic.IPStrategy{ExcludedIPs: []string{"10.0.0.0/8"}},
			xff:        "203.0.113.7, 10.0.2.147",
			expected:   "203.0.113.7",
		},
		{
			desc:       "missing header falls back to the remote address",
			ipStrategy: &dynamic.IPStrategy{Depth: 1},
			expected:   remoteIP,
		},
		{
			desc:       "too few entries falls back to the remote address",
			ipStrategy: &dynamic.IPStrategy{Depth: 2},
			xff:        "203.0.113.7",
			expected:   remoteIP,
		},
		{
			desc:       "malformed entry falls back to the remote address",
			ipStrategy: &dynamic.IPStrategy{Depth: 1},
			xff:        "not-an-ip",
			expected:   remoteIP,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			var logs bytes.Buffer
			ctx := zerolog.New(&logs).WithContext(t.Context())

			next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(http.StatusOK)
			})

			// Only the expected REMOTE_ADDR is denied, which checks what the rules see.
			handler, err := New(ctx, next, dynamic.CorazaWAF{
				Directives: []string{
					"SecRuleEngine On",
					`SecRule REMOTE_ADDR "@streq ` + test.expected + `" "id:9000002,phase:1,deny,status:403,log"`,
				},
				IPStrategy: test.ipStrategy,
			}, "test")
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
			req.RemoteAddr = remoteAddr
			if test.xff != "" {
				req.Header.Set("X-Forwarded-For", test.xff)
			}

			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)

			assert.Equal(t, http.StatusForbidden, recorder.Code)
			assert.Contains(t, logs.String(), `"client_ip":"`+test.expected+`"`)
		})
	}
}

func TestCorazaWAF_InvalidIPStrategy(t *testing.T) {
	_, err := New(t.Context(), http.NotFoundHandler(), dynamic.CorazaWAF{
		IPStrategy: &dynamic.IPStrategy{ExcludedIPs: []string{"not-a-cidr"}},
	}, "test")
	require.Error(t, err)
}

func TestCorazaWAF_LogsOneLinePerDecision(t *testing.T) {
	// Two scoring rules and one that decides, like the CRS.
	directives := []string{
		`SecAction "id:9000010,phase:1,pass,nolog,setvar:tx.score=0"`,
		`SecRule ARGS:a "@contains one" "id:9000011,phase:1,pass,log,msg:'First',logdata:'%{MATCHED_VAR}',setvar:tx.score=+3"`,
		`SecRule ARGS:a "@contains two" "id:9000012,phase:1,pass,log,msg:'Second',setvar:tx.score=+3"`,
		`SecRule TX:score "@ge 5" "id:9000013,phase:1,deny,status:403,log,msg:'Score %{tx.score}'"`,
		`SecRule ARGS:direct "@contains bad" "id:9000014,phase:1,deny,status:403,log,msg:'Direct',logdata:'%{MATCHED_VAR}'"`,
	}

	testCases := []struct {
		desc            string
		engine          string
		level           zerolog.Level
		query           string
		expectedStatus  int
		expectedMessage string // empty when nothing is logged.
		expectedRuleID  float64
		expectedVerdict string
		expectedData    string
		expectedReasons []any
	}{
		{
			desc:            "blocked",
			engine:          "On",
			level:           zerolog.InfoLevel,
			query:           "a=one+two",
			expectedStatus:  http.StatusForbidden,
			expectedMessage: "WAF: request blocked",
			expectedRuleID:  9000013,
			expectedVerdict: "Score 6",
			expectedReasons: []any{"9000011 First: one two", "9000012 Second:"},
		},
		{
			desc:            "blocked by a single rule",
			engine:          "On",
			level:           zerolog.InfoLevel,
			query:           "direct=bad",
			expectedStatus:  http.StatusForbidden,
			expectedMessage: "WAF: request blocked",
			expectedRuleID:  9000014,
			expectedVerdict: "Direct",
			expectedData:    "bad",
			expectedReasons: []any{},
		},
		{
			desc:            "detection only",
			engine:          "DetectionOnly",
			level:           zerolog.InfoLevel,
			query:           "a=one+two",
			expectedStatus:  http.StatusOK,
			expectedMessage: "WAF: request would be blocked",
			expectedRuleID:  9000013,
			expectedVerdict: "Score 6",
			expectedReasons: []any{"9000011 First: one two", "9000012 Second:"},
		},
		{
			desc:           "allowed with a match",
			engine:         "On",
			level:          zerolog.InfoLevel,
			query:          "a=one",
			expectedStatus: http.StatusOK,
		},
		{
			desc:            "allowed with a match at debug level",
			engine:          "On",
			level:           zerolog.DebugLevel,
			query:           "a=one",
			expectedStatus:  http.StatusOK,
			expectedMessage: "WAF: rules matched, request allowed",
			expectedReasons: []any{"9000011 First: one"},
		},
		{
			desc:           "no match at debug level",
			engine:         "On",
			level:          zerolog.DebugLevel,
			query:          "a=other",
			expectedStatus: http.StatusOK,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			var logs bytes.Buffer
			ctx := zerolog.New(&logs).Level(test.level).WithContext(t.Context())

			next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(http.StatusOK)
			})

			handler, err := New(ctx, next, dynamic.CorazaWAF{
				Directives: append([]string{"SecRuleEngine " + test.engine}, directives...),
			}, "test")
			require.NoError(t, err)
			logs.Reset() // Drop the line about creating the middleware.

			req := httptest.NewRequest(http.MethodGet, "http://example.com/path?"+test.query, nil)
			req.RequestURI = ""
			req.URL = &url.URL{Path: "/path", RawQuery: test.query}
			req.RemoteAddr = "203.0.113.7:1234"

			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			assert.Equal(t, test.expectedStatus, recorder.Code)

			if test.expectedMessage == "" {
				assert.Empty(t, logs.String())
				return
			}

			// Unmarshal fails when there is more than one line.
			var line map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &line), logs.String())

			assert.Equal(t, test.expectedMessage, line["message"])
			assert.Equal(t, "203.0.113.7", line["client_ip"])
			assert.Equal(t, http.MethodGet, line["method"])
			assert.Equal(t, "example.com", line["host"])
			assert.Equal(t, "/path?"+test.query, line["uri"])
			assert.Equal(t, test.expectedReasons, line["reasons"])
			if test.expectedRuleID != 0 {
				assert.Equal(t, test.expectedRuleID, line["rule_id"])
				assert.Equal(t, test.expectedVerdict, line["verdict"])
			}
			if test.expectedData != "" {
				assert.Equal(t, test.expectedData, line["data"])
			}
		})
	}
}

func TestShorten(t *testing.T) {
	assert.Equal(t, "short", shorten("short"))
	assert.Equal(t, strings.Repeat("検", 100)+"...", shorten(strings.Repeat("検", 101)))
	assert.Equal(t, "a?b", shorten("a\xff\xfeb"))
}
