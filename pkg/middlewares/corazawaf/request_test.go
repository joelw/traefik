package corazawaf

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

const blockAttackRule = `SecRule ARGS_POST "@contains attack" "id:9000002,phase:2,deny,status:403,log"`

func TestCorazaWAF_RequestBodyLimit(t *testing.T) {
	const limit = "SecRequestBodyLimit 1024\nSecRequestBodyInMemoryLimit 1024"
	pad := strings.Repeat("x", 5000)

	testCases := []struct {
		desc       string
		directives []string
		maxBody    int64
		body       string
		status     int
	}{
		{desc: "Reject passes a body below the limit", directives: []string{limit, "SecRequestBodyLimitAction Reject"}, body: "a=ok", status: http.StatusOK},
		{desc: "Reject inspects a body below the limit", directives: []string{limit, "SecRequestBodyLimitAction Reject"}, body: "a=attack", status: http.StatusForbidden},
		{desc: "Reject refuses a body above the limit", directives: []string{limit, "SecRequestBodyLimitAction Reject"}, body: "a=" + pad, status: http.StatusRequestEntityTooLarge},
		{desc: "Reject is the default", directives: []string{limit}, body: "a=" + pad, status: http.StatusRequestEntityTooLarge},
		{desc: "ProcessPartial passes a body above the limit", directives: []string{limit, "SecRequestBodyLimitAction ProcessPartial"}, body: "a=" + pad, status: http.StatusOK},
		{desc: "ProcessPartial inspects the part within the limit", directives: []string{limit, "SecRequestBodyLimitAction ProcessPartial"}, body: "a=attack&b=" + pad, status: http.StatusForbidden},
		{desc: "ProcessPartial does not inspect the rest", directives: []string{limit, "SecRequestBodyLimitAction ProcessPartial"}, body: "b=" + pad + "&a=attack", status: http.StatusOK},
		{desc: "DetectionOnly never refuses a body", directives: []string{limit, "SecRequestBodyLimitAction Reject", "SecRuleEngine DetectionOnly"}, body: "a=attack&b=" + pad, status: http.StatusOK},
		{desc: "MaxBodySize sets the limit", maxBody: 1024, body: "a=" + pad, status: http.StatusRequestEntityTooLarge},
		{desc: "SecRequestBodyLimit overrides MaxBodySize", maxBody: 1024, directives: []string{"SecRequestBodyLimit 10000"}, body: "b=" + pad + "&a=attack", status: http.StatusForbidden},
		{desc: "a body that is not inspected has no limit", directives: []string{limit, `SecAction "id:1,phase:1,pass,nolog,ctl:requestBodyAccess=Off"`}, body: "a=attack&b=" + pad, status: http.StatusOK},
	}

	for _, test := range testCases {
		for _, chunked := range []bool{false, true} {
			name := test.desc
			if chunked {
				name += " (chunked)"
			}
			t.Run(name, func(t *testing.T) {
				var got string
				next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
					b, err := io.ReadAll(req.Body)
					assert.NoError(t, err)
					got = string(b)
				})

				handler, err := New(context.Background(), next, dynamic.CorazaWAF{
					MaxBodySize: test.maxBody,
					Directives:  append([]string{"SecRuleEngine On", blockAttackRule}, test.directives...),
				}, "test")
				require.NoError(t, err)

				req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if chunked {
					req.ContentLength = -1
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				assert.Equal(t, test.status, rec.Code)
				if test.status == http.StatusOK {
					assert.Equal(t, test.body, got)
				} else {
					assert.Empty(t, got)
				}
			})
		}
	}
}

func TestCorazaWAF_RequestBodyLimitWithCRS(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), dynamic.CorazaWAF{
		UseOWASPCRS: true,
		MaxBodySize: 2048,
		Directives:  []string{"SecRuleEngine On"},
	}, "test")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("a="+strings.Repeat("x", 5000)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
}

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error {
	b.closed = true
	return nil
}

func TestCorazaWAF_PassesOnBodyErrorsAndClose(t *testing.T) {
	errBody := errors.New("client went away")
	body := &trackedBody{Reader: io.MultiReader(strings.NewReader("a=ok"), readerFunc(func([]byte) (int, error) { return 0, errBody }))}

	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		b, err := io.ReadAll(req.Body)
		assert.Equal(t, "a=ok", string(b))
		assert.ErrorIs(t, err, errBody)
		assert.NoError(t, req.Body.Close())
	})

	req := httptest.NewRequest(http.MethodPost, "/", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	newTestWAF(t, next).ServeHTTP(httptest.NewRecorder(), req)

	assert.True(t, body.closed)
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
