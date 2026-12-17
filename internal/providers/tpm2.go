package providers

// Package providers delegates the TPM 2.0 backend to internal/providers/tpm2,
// keeping it pure Go (CGO_ENABLED=0) while pkcs11 remains isolated here.
