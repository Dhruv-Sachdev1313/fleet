package conditional_access_microsoft_proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/pkg/fleethttp"
	"github.com/stretchr/testify/require"
)

func TestProxyStatusErrorCapturesBody(t *testing.T) {
	t.Run("captures status code and body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"upstream boom"}`))
		}))
		defer srv.Close()

		p, err := New(srv.URL, func() (string, error) { return "https://fleet.example.com", nil })
		require.NoError(t, err)

		_, err = p.SetComplianceStatus(t.Context(), "tenant", "secret", "device", "upn", true, "name", "macOS", "14.0", false, time.Now())
		require.Error(t, err)

		se, ok := errors.AsType[interface {
			error
			StatusCode() int
		}](err)
		require.True(t, ok)
		require.Equal(t, http.StatusInternalServerError, se.StatusCode())

		be, ok := errors.AsType[interface {
			error
			Body() string
		}](err)
		require.True(t, ok)
		require.Contains(t, be.Body(), "upstream boom")
	})

	t.Run("captures full body", func(t *testing.T) {
		const bodyLen = 1000
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(strings.Repeat("x", bodyLen)))
		}))
		defer srv.Close()

		p, err := New(srv.URL, func() (string, error) { return "https://fleet.example.com", nil })
		require.NoError(t, err)

		_, err = p.SetComplianceStatus(t.Context(), "tenant", "secret", "device", "upn", true, "name", "macOS", "14.0", false, time.Now())
		require.Error(t, err)

		be, ok := errors.AsType[interface {
			error
			Body() string
		}](err)
		require.True(t, ok)
		require.Len(t, be.Body(), bodyLen)
	})
}

func TestProxyQueryParametersAreEncoded(t *testing.T) {
	const (
		tenantID  = "tenant&fleetServerSecret=smuggled+x"
		secret    = "secret=a&b"
		messageID = "msg&entraTenantId=other"
	)

	var gotQuery url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	p, err := New(srv.URL, func() (string, error) { return "https://fleet.example.com", nil })
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		call     func() error
		expected url.Values
	}{
		{
			name: "get",
			call: func() error {
				_, err := p.Get(t.Context(), tenantID, secret)
				return err
			},
			expected: url.Values{"entraTenantId": {tenantID}, "fleetServerSecret": {secret}},
		},
		{
			name: "delete",
			call: func() error {
				_, err := p.Delete(t.Context(), tenantID, secret)
				return err
			},
			expected: url.Values{"entraTenantId": {tenantID}, "fleetServerSecret": {secret}},
		},
		{
			name: "get message status",
			call: func() error {
				_, err := p.GetMessageStatus(t.Context(), tenantID, secret, messageID)
				return err
			},
			expected: url.Values{"entraTenantId": {tenantID}, "fleetServerSecret": {secret}, "messageId": {messageID}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotQuery = nil
			require.NoError(t, tc.call())
			require.Equal(t, tc.expected, gotQuery)
		})
	}
}

func TestProxyTransportErrorMasksSecret(t *testing.T) {
	const (
		tenantID = "tenant-id"
		secret   = "super-secret-value-d41d8cd98f00"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close()

	p, err := New(srv.URL, func() (string, error) { return "https://fleet.example.com", nil })
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		call func() error
	}{
		{
			name: "get",
			call: func() error {
				_, err := p.Get(t.Context(), tenantID, secret)
				return err
			},
		},
		{
			name: "delete",
			call: func() error {
				_, err := p.Delete(t.Context(), tenantID, secret)
				return err
			},
		},
		{
			name: "get message status",
			call: func() error {
				_, err := p.GetMessageStatus(t.Context(), tenantID, secret, "message-id")
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			require.Error(t, err)
			require.NotContains(t, err.Error(), secret)
			require.Contains(t, err.Error(), "fleetServerSecret=MASKED")
			require.Contains(t, err.Error(), tenantID)
		})
	}
}

// proxyCalls returns a call for each Proxy method, covering the post, get and delete helpers.
func proxyCalls(p *Proxy) map[string]func(ctx context.Context) error {
	return map[string]func(ctx context.Context) error{
		"create": func(ctx context.Context) error {
			_, err := p.Create(ctx, "tenant")
			return err
		},
		"get": func(ctx context.Context) error {
			_, err := p.Get(ctx, "tenant", "secret")
			return err
		},
		"delete": func(ctx context.Context) error {
			_, err := p.Delete(ctx, "tenant", "secret")
			return err
		},
		"set compliance status": func(ctx context.Context) error {
			_, err := p.SetComplianceStatus(ctx, "tenant", "secret", "device", "upn", true, "name", "macOS", "14.0", true, time.Now())
			return err
		},
		"get message status": func(ctx context.Context) error {
			_, err := p.GetMessageStatus(ctx, "tenant", "secret", "message-id")
			return err
		},
	}
}

func TestProxyStalledRequestFollowsContext(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	p, err := New(srv.URL, func() (string, error) { return "https://fleet.example.com", nil })
	require.NoError(t, err)
	// Requests without a deadline in ctx are still bounded by the client.
	require.Equal(t, fleethttp.DefaultTimeout, p.c.Timeout)

	for name, call := range proxyCalls(p) {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()

			start := time.Now()
			err := call(ctx)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Less(t, time.Since(start), 5*time.Second)
		})
	}
}

func TestProxyRejectsOversizedResponse(t *testing.T) {
	oversized := `{"message_id":"` + strings.Repeat("a", maxProxyResponseBytes) + `"}`

	for _, withLength := range []bool{true, false} {
		t.Run(fmt.Sprintf("content length %t", withLength), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if withLength {
					w.Header().Set("Content-Length", strconv.Itoa(len(oversized)))
				} else {
					// Flushing first makes the server send the body chunked.
					w.(http.Flusher).Flush()
				}
				_, _ = w.Write([]byte(oversized))
			}))
			defer srv.Close()

			p, err := New(srv.URL, func() (string, error) { return "https://fleet.example.com", nil })
			require.NoError(t, err)

			for name, call := range proxyCalls(p) {
				t.Run(name, func(t *testing.T) {
					err := call(t.Context())
					if withLength {
						require.ErrorIs(t, err, fleethttp.ErrMaxSizeExceeded)
					} else {
						var maxBytesErr *http.MaxBytesError
						require.ErrorAs(t, err, &maxBytesErr)
					}
				})
			}
		})
	}
}
