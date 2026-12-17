package tpm2provider

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// WriteJSONFile atomically writes any HA/escrow bundle to path with mode 0600
// (temp file + fsync + rename + directory fsync).
func WriteJSONFile(path string, v any) error {
	cleanPath := filepath.Clean(path)
	return writeJSONAtomic(filepath.Dir(cleanPath), filepath.Base(cleanPath), v)
}

// ReadJSONFile reads a JSON bundle from path into a new T.
func ReadJSONFile[T any](path string) (*T, error) {
	cleanPath := filepath.Clean(path)
	data, err := os.ReadFile(cleanPath) // #nosec G304 -- operator-supplied input file path
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
