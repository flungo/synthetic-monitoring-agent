package tcp

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/grafana/synthetic-monitoring-agent/internal/model"
	sm "github.com/grafana/synthetic-monitoring-agent/pkg/pb/synthetic_monitoring"
	"github.com/prometheus/blackbox_exporter/config"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func TestName(t *testing.T) {
	name := Prober.Name(Prober{})
	require.Equal(t, name, "tcp")
}

func TestNewProber(t *testing.T) {
	testcases := map[string]struct {
		input       model.Check
		expected    Prober
		ExpectError bool
	}{
		"default": {
			input: model.Check{
				Check: sm.Check{
					Target: "www.grafana.com",
					Settings: sm.CheckSettings{
						Tcp: &sm.TcpSettings{},
					},
				},
			},
			expected: Prober{
				config: config.Module{
					Prober:  "tcp",
					Timeout: 0,
					TCP: config.TCPProbe{
						IPProtocol:         "ip6",
						IPProtocolFallback: true,
						QueryResponse:      []config.QueryResponse{},
					},
				},
			},
			ExpectError: false,
		},
		"no-settings": {
			input: model.Check{
				Check: sm.Check{
					Target: "www.grafana.com",
					Settings: sm.CheckSettings{
						Tcp: nil,
					},
				},
			},
			expected:    Prober{},
			ExpectError: true,
		},
	}

	ctx := testCtx(context.Background(), t)

	for name, testcase := range testcases {
		logger := zerolog.New(io.Discard)
		t.Run(name, func(t *testing.T) {
			actual, err := NewProber(ctx, testcase.input, logger)
			require.Equal(t, &testcase.expected, &actual)
			if testcase.ExpectError {
				require.Error(t, err, "unsupported check")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestSettingsToModule(t *testing.T) {
	testcases := map[string]struct {
		input    sm.TcpSettings
		expected config.Module
	}{
		"default": {
			input: sm.TcpSettings{},
			expected: config.Module{
				Prober:  "tcp",
				Timeout: 0,
				TCP: config.TCPProbe{
					IPProtocol:         "ip6",
					IPProtocolFallback: true,
					QueryResponse:      []config.QueryResponse{},
				},
			},
		},
		"partial-settings": {
			input: sm.TcpSettings{
				SourceIpAddress: "0.0.0.0",
				Tls:             true,
				IpVersion:       1,
			},
			expected: config.Module{
				Prober:  "tcp",
				Timeout: 0,
				TCP: config.TCPProbe{
					IPProtocol:         "ip4",
					IPProtocolFallback: false,
					QueryResponse:      []config.QueryResponse{},
					TLS:                true,
					SourceIPAddress:    "0.0.0.0",
				},
			},
		},
		"query-response-starttls": {
			input: sm.TcpSettings{
				QueryResponse: []sm.TCPQueryResponse{
					{
						Send:   []byte("EHLO grafana.com"),
						Expect: []byte("^250"),
					},
					{
						Expect:   []byte("^220"),
						StartTLS: true,
					},
				},
			},
			expected: config.Module{
				Prober:  "tcp",
				Timeout: 0,
				TCP: config.TCPProbe{
					IPProtocol:         "ip6",
					IPProtocolFallback: true,
					QueryResponse: []config.QueryResponse{
						{
							Expect: config.MustNewRegexp("^250"),
							Send:   "EHLO grafana.com",
						},
						{
							Expect:   config.MustNewRegexp("^220"),
							StartTLS: true,
						},
					},
				},
			},
		},
	}

	ctx := testCtx(context.Background(), t)

	for name, testcase := range testcases {
		logger := zerolog.New(io.Discard)
		t.Run(name, func(t *testing.T) {
			actual, err := settingsToModule(ctx, &testcase.input, logger)
			require.NoError(t, err)
			require.Equal(t, &testcase.expected, &actual)
			// Regression guard: the produced slice must have exactly one
			// entry per input query_response, not double (the slice used to
			// be allocated with make(..., len) and then appended to).
			require.Len(t, actual.TCP.QueryResponse, len(testcase.input.QueryResponse))
		})
	}
}

func testCtx(ctx context.Context, t *testing.T) context.Context {
	if deadline, ok := t.Deadline(); ok {
		ctx, cancel := context.WithDeadline(ctx, deadline)
		t.Cleanup(cancel)
		return ctx
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	t.Cleanup(cancel)

	return ctx
}
