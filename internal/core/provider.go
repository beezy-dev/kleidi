package core

import (
	"context"

	"k8s.io/kms/pkg/service"
)

// Provider defines the cryptographic backend contract for Kleidi.
// It extends Kubernetes KMSv2 service.Service with backend identification
// and graceful resource shutdown.
type Provider interface {
	service.Service
	Name() string
	Close(ctx context.Context) error
}
