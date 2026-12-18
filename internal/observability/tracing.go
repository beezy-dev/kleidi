package observability

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"google.golang.org/grpc/stats"
)

const defaultOTelServiceName = "kleidi-kms-plugin"

// TraceConfig configures OpenTelemetry trace context propagation and optional OTLP export.
type TraceConfig struct {
	Endpoint       string
	Protocol       string
	Insecure       bool
	ServiceName    string
	ServiceVersion string
}

// InitTracing configures OpenTelemetry W3C TraceContext and Baggage propagators
// so inbound KMSv2 gRPC trace metadata propagates cleanly.
func InitTracing() {
	otel.SetTextMapPropagator(
		propagation.NewCompositeTextMapPropagator(
			propagation.TraceContext{},
			propagation.Baggage{},
		),
	)
}

// SetupTracing initializes W3C TraceContext/Baggage propagation and, when an OTLP
// endpoint is configured (via cfg.Endpoint or OTEL_EXPORTER_OTLP[_TRACES]_ENDPOINT),
// registers a batched OTLP gRPC or HTTP TracerProvider. When no endpoint is configured,
// it installs propagation only and returns a no-op shutdown function.
func SetupTracing(ctx context.Context, cfg TraceConfig) (func(context.Context) error, error) {
	InitTracing()

	endpoint := firstNonEmpty(
		cfg.Endpoint,
		os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"),
		os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
	)
	if endpoint == "" {
		return func(context.Context) error { return nil }, nil
	}

	proto := strings.ToLower(firstNonEmpty(
		cfg.Protocol,
		os.Getenv("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"),
		os.Getenv("OTEL_EXPORTER_OTLP_PROTOCOL"),
		"grpc",
	))

	insecure := cfg.Insecure || parseBoolEnv(
		os.Getenv("OTEL_EXPORTER_OTLP_TRACES_INSECURE"),
		os.Getenv("OTEL_EXPORTER_OTLP_INSECURE"),
	)

	exporter, err := newOTLPTraceExporter(ctx, endpoint, proto, insecure)
	if err != nil {
		return nil, err
	}

	serviceName := firstNonEmpty(cfg.ServiceName, os.Getenv("OTEL_SERVICE_NAME"), defaultOTelServiceName)
	attrs := []attribute.KeyValue{attribute.String("service.name", serviceName)}
	if ver := strings.TrimSpace(cfg.ServiceVersion); ver != "" {
		attrs = append(attrs, attribute.String("service.version", ver))
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(resource.NewSchemaless(attrs...)),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}

func newOTLPTraceExporter(ctx context.Context, endpoint, protocol string, insecure bool) (*otlptrace.Exporter, error) {
	useURL := strings.Contains(endpoint, "://")
	var parsedURL *url.URL
	if useURL {
		u, err := url.Parse(endpoint)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid OTLP endpoint URL %q", endpoint)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("unsupported OTLP endpoint scheme %q (supported: http, https)", u.Scheme)
		}
		parsedURL = u
	}
	plainHTTP := insecure || (parsedURL != nil && strings.EqualFold(parsedURL.Scheme, "http"))

	switch protocol {
	case "grpc":
		var opts []otlptracegrpc.Option
		if useURL {
			opts = append(opts, otlptracegrpc.WithEndpointURL(endpoint))
		} else {
			opts = append(opts, otlptracegrpc.WithEndpoint(endpoint))
		}
		if plainHTTP {
			opts = append(opts, otlptracegrpc.WithInsecure())
		}
		return otlptracegrpc.New(ctx, opts...)
	case "http", "http/protobuf":
		var opts []otlptracehttp.Option
		if useURL {
			httpURL := endpoint
			if parsedURL.Path == "" || parsedURL.Path == "/" {
				uCopy := *parsedURL
				uCopy.Path = "/v1/traces"
				httpURL = uCopy.String()
			}
			opts = append(opts, otlptracehttp.WithEndpointURL(httpURL))
		} else {
			opts = append(opts, otlptracehttp.WithEndpoint(endpoint))
		}
		if plainHTTP {
			opts = append(opts, otlptracehttp.WithInsecure())
		}
		return otlptracehttp.New(ctx, opts...)
	default:
		return nil, fmt.Errorf("unsupported OTLP protocol %q (supported: grpc, http, http/protobuf)", protocol)
	}
}

func parseBoolEnv(vals ...string) bool {
	raw := firstNonEmpty(vals...)
	if raw == "" {
		return false
	}
	b, err := strconv.ParseBool(raw)
	return err == nil && b
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// NewGRPCServerHandler returns an OpenTelemetry gRPC stats.Handler for server instrumentation.
func NewGRPCServerHandler() stats.Handler {
	return otelgrpc.NewServerHandler()
}
