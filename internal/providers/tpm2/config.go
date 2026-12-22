package tpm2provider

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/go-tpm/tpm2"
)

const (
	// DefaultDevice is the kernel TPM 2.0 resource manager device path.
	DefaultDevice = "/dev/tpmrm0"
	// DefaultKeyDir stores versioned TPM-sealed KEK records.
	DefaultKeyDir = "/var/lib/kleidi/tpm2/keys"
	// DefaultSRKHandle is the standard TCG ECC Storage Root Key persistent handle.
	DefaultSRKHandle = "0x81000001"
	// DefaultPCRBank is the default hash bank used when PCR policy binding is enabled.
	DefaultPCRBank = "sha256"
)

// PCRPolicyConfig controls optional PCR sealing policy for unsealing KEKs.
// Per ADR-8, Enabled defaults to false (SRK + optional authValue) so routine
// Linux kernel/initrd upgrades do not break etcd secret decryption.
type PCRPolicyConfig struct {
	Enabled bool   `json:"enabled"`
	Bank    string `json:"bank,omitempty"`
	PCRs    []uint `json:"pcrs,omitempty"`
}

// Config configures the Kleidi TPM 2.0 provider.
type Config struct {
	Device       string `json:"device"`
	KeyDir       string `json:"keyDir"`
	ActiveKeyID  string `json:"activeKeyID,omitempty"`
	SRKHandle    string `json:"srkHandle,omitempty"`
	AuthValueEnv string `json:"authValueEnv,omitempty"`
	// AuthValueFile is preferred over AuthValueEnv: environment variables are
	// readable via /proc/<pid>/environ, a 0600 file (e.g. a mounted Secret) is not.
	AuthValueFile string          `json:"authValueFile,omitempty"`
	PCRPolicy     PCRPolicyConfig `json:"pcrPolicy"`
	AutoInit      *bool           `json:"autoInit,omitempty"`
}

// AutoInitEnabled returns whether empty KeyDirs automatically initialize a v1 KEK.
func (c *Config) AutoInitEnabled() bool {
	if c == nil || c.AutoInit == nil {
		return true
	}
	return *c.AutoInit
}

// ApplyDefaults populates omitted optional configuration values.
func (c *Config) ApplyDefaults() {
	if c.Device == "" {
		c.Device = DefaultDevice
	}
	if c.KeyDir == "" {
		c.KeyDir = DefaultKeyDir
	}
	if c.SRKHandle == "" {
		c.SRKHandle = DefaultSRKHandle
	}
	if c.PCRPolicy.Bank == "" {
		c.PCRPolicy.Bank = DefaultPCRBank
	}
}

// Validate checks configuration consistency before initializing the provider.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("tpm2 config cannot be nil")
	}
	if _, err := c.ParseSRKHandle(); err != nil {
		return err
	}
	if c.AuthValueFile != "" {
		// Fail closed: never silently seal keys without the configured authValue.
		data, err := os.ReadFile(filepath.Clean(c.AuthValueFile)) // #nosec G304 -- operator-supplied config path
		if err != nil {
			return fmt.Errorf("authValueFile %q unreadable: %w", c.AuthValueFile, err)
		}
		empty := len(strings.TrimRight(string(data), "\r\n")) == 0
		zeroBytes(data)
		if empty {
			return fmt.Errorf("authValueFile %q is empty", c.AuthValueFile)
		}
	}
	if c.PCRPolicy.Enabled {
		if !strings.EqualFold(c.PCRPolicy.Bank, "sha256") {
			return fmt.Errorf("unsupported PCR bank %q (only sha256 is supported)", c.PCRPolicy.Bank)
		}
		if len(c.PCRPolicy.PCRs) == 0 {
			return fmt.Errorf("pcrPolicy.enabled requires at least one PCR index")
		}
		for _, pcr := range c.PCRPolicy.PCRs {
			if pcr > 23 {
				return fmt.Errorf("invalid PCR index %d (must be 0..23)", pcr)
			}
		}
	}
	return nil
}

// ParseSRKHandle parses the configured persistent SRK handle safely.
func (c *Config) ParseSRKHandle() (tpm2.TPMHandle, error) {
	raw := c.SRKHandle
	if raw == "" {
		raw = DefaultSRKHandle
	}
	parsed, err := strconv.ParseUint(raw, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid srkHandle %q: %w", raw, err)
	}
	return tpm2.TPMHandle(uint32(parsed)), nil
}

// ResolveAuthValue returns the optional TPM authValue bytes, read from
// AuthValueFile (preferred) or AuthValueEnv. Trailing newlines are trimmed from files.
func (c *Config) ResolveAuthValue() []byte {
	if c == nil {
		return nil
	}
	if c.AuthValueFile != "" {
		data, err := os.ReadFile(filepath.Clean(c.AuthValueFile)) // #nosec G304 -- operator-supplied config path
		if err == nil {
			val := []byte(strings.TrimRight(string(data), "\r\n"))
			zeroBytes(data)
			if len(val) > 0 {
				return val
			}
		}
	}
	if c.AuthValueEnv == "" {
		return nil
	}
	val := os.Getenv(c.AuthValueEnv)
	if val == "" {
		return nil
	}
	return []byte(val)
}

// LoadConfig reads and validates a TPM 2.0 JSON configuration file.
func LoadConfig(configFilePath string) (*Config, error) {
	cleanPath := filepath.Clean(configFilePath)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat tpm2 config file %q: %w", cleanPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("tpm2 config path is a directory: %s", cleanPath)
	}
	data, err := os.ReadFile(cleanPath) // #nosec G304 -- configFilePath is an operator-supplied CLI flag path
	if err != nil {
		return nil, fmt.Errorf("failed to read tpm2 config file %q: %w", cleanPath, err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid JSON in tpm2 config file %q: %w", cleanPath, err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}
