package utils

import (
	"os"
	"testing"
)

func TestValidateListenAddr(t *testing.T) {
	testCases := []struct {
		name      string
		input     string
		want      string
		expectErr bool
	}{
		{
			name:  "valid unix socket path",
			input: "unix:///tmp/kleidi/kleidi-kms-plugin.socket",
			want:  "/tmp/kleidi/kleidi-kms-plugin.socket",
		},
		{
			name:  "valid abstract unix socket",
			input: "unix:///@kleidi-kms-plugin.socket",
			want:  "@kleidi-kms-plugin.socket",
		},
		{
			name:      "empty string",
			input:     "",
			expectErr: true,
		},
		{
			name:      "non-unix scheme",
			input:     "http://127.0.0.1:8080",
			expectErr: true,
		},
		{
			name:      "invalid url",
			input:     "://bad-url",
			expectErr: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateListenAddr(tc.input)
			if tc.expectErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil (result=%q)", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("expected %q, got %q", tc.want, got)
			}
		})
	}
}

func TestValidateProvider(t *testing.T) {
	for _, valid := range []string{"hvault", "softhsm", "tpm", "tpm2"} {
		t.Run("valid_"+valid, func(t *testing.T) {
			got, err := ValidateProvider(valid)
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", valid, err)
			}
			if got != valid {
				t.Errorf("expected %q, got %q", valid, got)
			}
		})
	}

	for _, invalid := range []string{"", "aws", "pkcs11"} {
		t.Run("invalid_"+invalid, func(t *testing.T) {
			if _, err := ValidateProvider(invalid); err == nil {
				t.Fatalf("expected error for provider %q, got nil", invalid)
			}
		})
	}
}

func TestValidateConfigfile(t *testing.T) {
	got, err := ValidateConfigfile("/opt/kleidi/config.json")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "/opt/kleidi/config.json" {
		t.Errorf("expected /opt/kleidi/config.json, got %q", got)
	}

	if _, err := ValidateConfigfile(""); err == nil {
		t.Fatal("expected error for empty config file path, got nil")
	}
}

func TestValidateSocketMode(t *testing.T) {
	for _, tc := range []struct {
		input     string
		want      os.FileMode
		expectErr bool
	}{
		{input: "0600", want: 0o600},
		{input: "600", want: 0o600},
		{input: "0660", want: 0o660},
		{input: "", expectErr: true},
		{input: "0666", expectErr: true},
		{input: "0777", expectErr: true},
		{input: "not-octal", expectErr: true},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := ValidateSocketMode(tc.input)
			if tc.expectErr {
				if err == nil {
					t.Fatalf("expected error for %q, got mode %o", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("expected mode %o, got %o", tc.want, got)
			}
		})
	}
}

func TestValidateMode(t *testing.T) {
	for _, valid := range []string{"kmsv2", "standalone", "both"} {
		t.Run("valid_"+valid, func(t *testing.T) {
			got, err := ValidateMode(valid)
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", valid, err)
			}
			if got != valid {
				t.Errorf("expected %q, got %q", valid, got)
			}
		})
	}
	for _, invalid := range []string{"", "rest", "v1"} {
		t.Run("invalid_"+invalid, func(t *testing.T) {
			if _, err := ValidateMode(invalid); err == nil {
				t.Fatalf("expected error for invalid mode %q", invalid)
			}
		})
	}
}
