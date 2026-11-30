// Package telemetry provides OTel SDK setup and correlation helpers (W3C Trace Context).
package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Setup configures global propagators (W3C) and a minimal SDK tracer.
// Full OTLP export is configured via Alloy in observability profiles.
func Setup(service string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{},
	))
	tp := sdktrace.NewTracerProvider()
	otel.SetTracerProvider(tp)
	_ = service
	return tp.Shutdown, nil
}
