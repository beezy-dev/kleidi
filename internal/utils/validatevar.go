package utils

import (
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"go.uber.org/zap"
)

func ValidateListenAddr(listenAddr string) (string, error) {

	// The only valid protocol defined for a Kubernetes KMS plugin is "unix".
	const (
		proto = "unix"
	)

	url, err := url.Parse(listenAddr)
	if err != nil {
		return "", fmt.Errorf("/!\\ invalid listen-addr %q, error: %v", listenAddr, err)
	}

	if len(listenAddr) == 0 {
		return url.Path, fmt.Errorf("/!\\ can not be an empty string")
	}

	if url.Scheme != proto {
		return url.Scheme, fmt.Errorf("/!\\ proto can be different than unix")
	}

	if strings.HasPrefix(url.Path, "/@") {
		return strings.TrimPrefix(url.Path, "/"), nil
	}

	zap.L().Info("INFO: flag -listen set to " + listenAddr)
	return url.Path, nil
}

func ValidateProvider(providerService string) (string, error) {

	providerServices := []string{"hvault", "softhsm", "tpm", "tpm2"}
	if !slices.Contains(providerServices, providerService) {
		return providerService, fmt.Errorf("/!\\ flag -provider is not supported. Only %v are valid options", providerServices)
	}

	zap.L().Info("INFO: flag -provider set to " + providerService)
	return providerService, nil
}

func ValidateConfigfile(providerConfigFile string) (string, error) {

	if len(providerConfigFile) == 0 {
		return providerConfigFile, fmt.Errorf("/!\\ can not be an empty string")
	}

	zap.L().Info("INFO: flag -configfile set to " + providerConfigFile)
	return providerConfigFile, nil

}

// ValidateSocketMode parses an octal Unix socket file mode, permitting only 0600 or 0660.
func ValidateSocketMode(mode string) (os.FileMode, error) {
	if mode == "" {
		return 0, fmt.Errorf("/!\\ socket-mode cannot be empty (allowed: 0600, 0660)")
	}
	parsed, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("/!\\ invalid socket-mode %q: %w", mode, err)
	}
	fm := os.FileMode(parsed)
	if fm != 0o600 && fm != 0o660 {
		return 0, fmt.Errorf("/!\\ unsupported socket-mode %04o: only 0600 and 0660 are allowed", fm)
	}
	return fm, nil
}

// ValidateMode checks that the daemon server mode is one of kmsv2, standalone, or both.
func ValidateMode(mode string) (string, error) {
	validModes := []string{"kmsv2", "standalone", "both"}
	if !slices.Contains(validModes, mode) {
		return mode, fmt.Errorf("/!\\ flag -mode %q is not supported; valid options: %v", mode, validModes)
	}
	zap.L().Info("INFO: flag -mode set to " + mode)
	return mode, nil
}
