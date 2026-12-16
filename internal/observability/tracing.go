package observability

import (
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"google.golang.org/grpc/stats"
)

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

// NewGRPCServerHandler returns an OpenTelemetry gRPC stats.Handler for server instrumentation.
func NewGRPCServerHandler() stats.Handler {
	return otelgrpc.NewServerHandler()
}
