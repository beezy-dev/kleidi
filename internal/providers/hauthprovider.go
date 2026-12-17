package providers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	hvaultapi "github.com/hashicorp/vault/api"
	certauth "github.com/hashicorp/vault/api/auth/cert"
	k8sauth "github.com/hashicorp/vault/api/auth/kubernetes"
)

type authConfig struct {
	Method           string
	RoleName         string
	MountPath        string
	AppRoleRoleID    string
	AppRoleRoleFile  string
	AppRoleRoleEnv   string
	AppRoleSecretFile string
	AppRoleSecretEnv string
}

type appRoleAuth struct {
	cfg authConfig
}

func (a *appRoleAuth) Login(ctx context.Context, client *hvaultapi.Client) (*hvaultapi.Secret, error) {
	roleID, err := resolveSecretValue(a.cfg.AppRoleRoleFile, a.cfg.AppRoleRoleEnv, "VAULT_APPROLE_ROLE_ID", a.cfg.AppRoleRoleID)
	if err != nil {
		return nil, fmt.Errorf("resolve Vault AppRole role_id: %w", err)
	}
	if roleID == "" {
		return nil, errors.New("Vault AppRole role_id is empty")
	}

	secretID, err := resolveSecretValue(a.cfg.AppRoleSecretFile, a.cfg.AppRoleSecretEnv, "VAULT_APPROLE_SECRET_ID", "")
	if err != nil {
		return nil, fmt.Errorf("resolve Vault AppRole secret_id: %w", err)
	}
	if secretID == "" && (strings.TrimSpace(a.cfg.AppRoleSecretFile) != "" || strings.TrimSpace(a.cfg.AppRoleSecretEnv) != "") {
		return nil, errors.New("Vault AppRole secret_id is configured but empty")
	}

	payload := map[string]any{
		"role_id": roleID,
	}
	if secretID != "" {
		payload["secret_id"] = secretID
	}

	mount := strings.Trim(a.cfg.MountPath, "/")
	if mount == "" {
		mount = "approle"
	}
	return client.Logical().WriteWithContext(ctx, fmt.Sprintf("auth/%s/login", mount), payload)
}

func resolveSecretValue(filePath, envName, defaultEnvName, inline string) (string, error) {
	if strings.TrimSpace(filePath) != "" {
		clean := filepath.Clean(filePath)
		data, err := os.ReadFile(clean) // #nosec G304 -- operator-configured credential file path
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(data)), nil
	}
	if strings.TrimSpace(envName) != "" {
		return strings.TrimSpace(os.Getenv(envName)), nil
	}
	if defaultEnvName != "" {
		if v := strings.TrimSpace(os.Getenv(defaultEnvName)); v != "" {
			return v, nil
		}
	}
	return strings.TrimSpace(inline), nil
}

func getK8sAuth(roleName string, mountPath string) (hvaultapi.AuthMethod, error) {
	return k8sauth.NewKubernetesAuth(
		roleName,
		k8sauth.WithMountPath(mountPath))
}

func getCertAuth(roleName string, mountPath string) (hvaultapi.AuthMethod, error) {
	return certauth.NewCertAuth(
		certauth.WithRole(roleName),
		certauth.WithMountPath(mountPath))
}

func createAuthMethod(cfg authConfig) (hvaultapi.AuthMethod, error) {
	switch cfg.Method {
	case "k8s":
		return getK8sAuth(cfg.RoleName, cfg.MountPath)
	case "cert":
		return getCertAuth(cfg.RoleName, cfg.MountPath)
	case "approle":
		return &appRoleAuth{cfg: cfg}, nil
	default:
		return nil, errors.New("Unsupported auth method: " + cfg.Method)
	}
}
