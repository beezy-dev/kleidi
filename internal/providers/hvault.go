/*
Hashicorp Vault iteration of the PKCS11 interface from KMSv2 mockup example
Author: rom@beezy.dev
Apache 2.0 License
*/
package providers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/beezy-dev/kleidi/v2/internal/core"
	"github.com/hashicorp/vault/api"
	"go.uber.org/zap"
	"k8s.io/kms/pkg/service"
)

const (
	retrySleep        = 150 * time.Millisecond
	healthMinInterval = 10 * time.Second
)

var _ core.Provider = &hvaultRemoteService{}

type hvaultRemoteService struct {
	*api.Client
	ClientAuthMethod api.AuthMethod

	loginMu        sync.Mutex
	initOnce       sync.Once
	stopOnce       sync.Once
	stopCh         chan struct{}
	bgWg           sync.WaitGroup
	certReloader   *ReloadableClientCert
	closeIdleConns func()

	// healthInterval rate-limits the encrypt/decrypt round-trip in Health (written to Vault audit logs).
	// Zero disables caching.
	healthInterval time.Duration
	healthMu       sync.Mutex
	lastHealthOK   time.Time

	keyMu             sync.RWMutex
	LatestKeyID       string
	knownKeyIDs       map[string]string
	Namespace         string `json:"namespace"`
	Transitkey        string `json:"transitkey"`
	Vaultrole         string `json:"vaultrole"`
	Address           string `json:"address"`
	AuthPath          string `json:"authpath"`
	TransitPath       string `json:"transitpath"`
	AuthMethod        string `json:"authmethod"`
	ClientCert        string `json:"clientCert"`
	ClientKey         string `json:"clientKey"`
	CACert            string `json:"caCert"`
	AppRoleRoleID     string `json:"appRoleRoleId"`
	AppRoleRoleFile   string `json:"appRoleRoleIdFile"`
	AppRoleRoleEnv    string `json:"appRoleRoleIdEnv"`
	AppRoleSecretFile string `json:"appRoleSecretIdFile"`
	AppRoleSecretEnv  string `json:"appRoleSecretIdEnv"`
}

// Name returns the provider identifier.
func (s *hvaultRemoteService) Name() string {
	return "hvault"
}

func (s *hvaultRemoteService) ensureStopCh() chan struct{} {
	s.initOnce.Do(func() {
		s.stopCh = make(chan struct{})
	})
	return s.stopCh
}

// Close stops background Vault token renewal goroutines and waits until complete or ctx expires.
func (s *hvaultRemoteService) Close(ctx context.Context) error {
	stopCh := s.ensureStopCh()
	s.stopOnce.Do(func() {
		close(stopCh)
	})

	done := make(chan struct{})
	go func() {
		s.bgWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *hvaultRemoteService) getLatestKeyID() string {
	s.keyMu.RLock()
	defer s.keyMu.RUnlock()
	return s.LatestKeyID
}

func (s *hvaultRemoteService) setLatestKeyID(id string) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	s.LatestKeyID = id
}

func wrapOrReturnErr(err error) error {
	if err == nil {
		return nil
	}
	wrappedErr := WrapVaultError(err.Error())
	if _, ok := wrappedErr.(*hVaultErr); ok {
		return wrappedErr
	}
	return err
}

func readConfig(configFilePath string) (*hvaultRemoteService, error) {
	cleanPath := filepath.Clean(configFilePath)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat vault config file %q: %w", cleanPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("vault config path is a directory: %s", cleanPath)
	}
	data, err := os.ReadFile(cleanPath) // #nosec G304 -- configFilePath is an operator-supplied CLI flag path
	if err != nil {
		return nil, fmt.Errorf("failed to read vault config file %q: %w", cleanPath, err)
	}
	vaultService := &hvaultRemoteService{}
	if err := json.Unmarshal(data, vaultService); err != nil {
		return nil, fmt.Errorf("invalid JSON config file %q: %w", cleanPath, err)
	}
	if vaultService.TransitPath == "" {
		vaultService.TransitPath = "transit"
	}
	vaultService.healthInterval = healthMinInterval
	vaultService.ensureStopCh()
	return vaultService, nil
}

func (s *hvaultRemoteService) authConfig() authConfig {
	return authConfig{
		Method:            s.AuthMethod,
		RoleName:          s.Vaultrole,
		MountPath:         s.AuthPath,
		AppRoleRoleID:     s.AppRoleRoleID,
		AppRoleRoleFile:   s.AppRoleRoleFile,
		AppRoleRoleEnv:    s.AppRoleRoleEnv,
		AppRoleSecretFile: s.AppRoleSecretFile,
		AppRoleSecretEnv:  s.AppRoleSecretEnv,
	}
}

func (s *hvaultRemoteService) refreshTLSIfChanged() {
	if s != nil && s.certReloader != nil && s.certReloader.HasChanged() && s.closeIdleConns != nil {
		s.closeIdleConns()
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func configureVaultTLS(cfg *api.Config, svc *hvaultRemoteService) (*ReloadableClientCert, func(), error) {
	if cfg == nil || cfg.HttpClient == nil {
		return nil, nil, nil
	}
	transport, ok := cfg.HttpClient.Transport.(*http.Transport)
	if !ok || transport == nil {
		return nil, nil, nil
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if transport.TLSClientConfig != nil {
		tlsCfg = transport.TLSClientConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	if caPath := strings.TrimSpace(svc.CACert); caPath != "" {
		pemData, err := os.ReadFile(filepath.Clean(caPath)) // #nosec G304 -- operator-configured Vault CA path
		if err != nil {
			return nil, nil, fmt.Errorf("read Vault CA cert %q: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, nil, fmt.Errorf("parse Vault CA cert %q: invalid PEM", caPath)
		}
		tlsCfg.RootCAs = pool
	}

	certPath := firstNonEmpty(svc.ClientCert, os.Getenv(api.EnvVaultClientCert))
	keyPath := firstNonEmpty(svc.ClientKey, os.Getenv(api.EnvVaultClientKey))
	var reloader *ReloadableClientCert
	if certPath != "" || keyPath != "" {
		var err error
		reloader, err = NewReloadableClientCert(certPath, keyPath)
		if err != nil {
			return nil, nil, err
		}
		tlsCfg.Certificates = nil
		tlsCfg.GetClientCertificate = reloader.GetClientCertificate
	}

	transport.TLSClientConfig = tlsCfg
	return reloader, transport.CloseIdleConnections, nil
}

func setupClient(ctx context.Context, cfg *api.Config, ns string, authCfg authConfig) (*api.Client, api.AuthMethod, *api.Secret, error) {
	authMethod, err := createAuthMethod(authCfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create auth method: %w", err)
	}
	client, err := api.NewClient(cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to initialize Vault client: %w", err)
	}
	client.SetNamespace(ns)
	authInfo, err := client.Auth().Login(ctx, authMethod)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to log in to Vault: %w", err)
	}
	if authInfo == nil {
		return nil, nil, nil, errors.New("no auth info was returned after Vault login")
	}
	return client, authMethod, authInfo, nil
}

// NewVaultClientRemoteService creates and initializes a Vault Transit KMS provider.
// ctx bounds the initial login and key discovery so startup honours shutdown signals.
func NewVaultClientRemoteService(ctx context.Context, configFilePath string) (core.Provider, error) {
	vaultService, err := readConfig(configFilePath)
	if err != nil {
		return nil, err
	}
	vaultconfig := api.DefaultConfig()
	vaultconfig.Address = vaultService.Address

	reloader, closeIdle, err := configureVaultTLS(vaultconfig, vaultService)
	if err != nil {
		return nil, err
	}
	vaultService.certReloader = reloader
	vaultService.closeIdleConns = closeIdle

	zap.L().Debug("Config loaded:", zap.String("Vault address", vaultService.Address),
		zap.String("Transit key name", vaultService.Transitkey),
		zap.String("Vault role", vaultService.Vaultrole),
		zap.String("Vault namespace", vaultService.Namespace),
		zap.String("Auth method", vaultService.AuthMethod),
		zap.String("Auth mount path", vaultService.AuthPath),
		zap.String("Transit engine mount path", vaultService.TransitPath),
	)

	client, authMethod, authInfo, err := setupClient(ctx, vaultconfig,
		vaultService.Namespace,
		vaultService.authConfig())
	if err != nil {
		return nil, err
	}
	vaultService.Client = client
	vaultService.ClientAuthMethod = authMethod

	// Obtain latest version of the transit key and create a key ID for it.
	key, err := vaultService.GetTransitKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to find transit key: %w", err)
	}
	latestKeyID := vaultService.updateTransitKeyCache(key)
	if latestKeyID == "" {
		return nil, errors.New("empty transit key ID returned by Vault")
	}
	zap.L().Info("Received key ID on startup: " + latestKeyID)

	// Initial token check.
	if err := vaultService.CheckTokenValidity(ctx); err != nil {
		return nil, fmt.Errorf("initial token validity check failed: %w", err)
	}

	vaultService.startTokenWatcher(authInfo)
	return vaultService, nil
}

func (s *hvaultRemoteService) Encrypt(ctx context.Context, uid string, plaintext []byte) (*service.EncryptResponse, error) {
	zap.L().Debug("Received encrypt request", zap.String("uid", uid))
	enresult, err := s.encrypt(ctx, plaintext)
	if err != nil {
		zap.L().Error("enresult: invalid response", zap.String("uid", uid))
		return nil, errors.New("invalid response")
	}

	currentKeyID := s.getLatestKeyID()
	if ctVer := extractVaultCiphertextVersion(enresult); ctVer != "" && ctVer != extractKeyIDVersion(currentKeyID) {
		matchedKeyID, kerr := s.keyIDForVersion(ctx, ctVer)
		if kerr != nil || matchedKeyID == "" {
			zap.L().Error("unable to resolve Vault keyID matching ciphertext version",
				zap.String("uid", uid),
				zap.String("ciphertextVersion", ctVer),
				zap.Error(kerr))
			return nil, fmt.Errorf("unable to resolve Vault keyID for version %s", ctVer)
		}
		currentKeyID = matchedKeyID
	}

	return &service.EncryptResponse{
		Ciphertext: enresult,
		KeyID:      currentKeyID,
		Annotations: map[string][]byte{
			annotationKey: []byte("1"),
		},
	}, nil
}

func (s *hvaultRemoteService) encrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	enckeypath := fmt.Sprintf("%s/encrypt/%s", s.TransitPath, s.Transitkey)
	encodepayload := map[string]interface{}{
		"plaintext": base64.StdEncoding.EncodeToString(plaintext),
	}
	encrypt, err := retryVaultOp(s, ctx, 3, retrySleep, func() (*api.Secret, error) {
		return s.Client.Logical().WriteWithContext(ctx, enckeypath, encodepayload)
	})
	if err != nil {
		zap.L().Error("encrypt: error: " + err.Error())
		return nil, wrapOrReturnErr(err)
	}
	enresult, ok := encrypt.Data["ciphertext"].(string)
	if !ok {
		zap.L().Error("enresult: invalid response")
		return nil, errors.New("invalid response")
	}
	return []byte(enresult), nil
}

func (s *hvaultRemoteService) Decrypt(ctx context.Context, uid string, req *service.DecryptRequest) ([]byte, error) {
	zap.L().Debug("Received decrypt request", zap.String("uid", uid))
	if len(req.Annotations) != 1 {
		zap.L().Error("len:annotations: "+fmt.Sprintf("%v", req.Annotations), zap.String("uid", uid))
		return nil, fmt.Errorf("/!\\ invalid annotations")
	}
	if v, ok := req.Annotations[annotationKey]; !ok || string(v) != "1" {
		return nil, fmt.Errorf("/!\\ invalid version in annotations")
	}
	keyVer := extractKeyIDVersion(req.KeyID)
	if keyVer == "" {
		zap.L().Error("invalid keyID", zap.String("uid", uid), zap.String("keyID", req.KeyID))
		return nil, fmt.Errorf("/!\\ invalid keyID")
	}
	ctVer := extractVaultCiphertextVersion(req.Ciphertext)
	if ctVer == "" || ctVer != keyVer {
		zap.L().Error("keyID version does not match Vault ciphertext version",
			zap.String("uid", uid),
			zap.String("keyID", req.KeyID),
			zap.String("keyVersion", keyVer),
			zap.String("ciphertextVersion", ctVer))
		return nil, fmt.Errorf("/!\\ invalid keyID")
	}
	if !s.verifyKnownKeyID(ctx, req.KeyID, keyVer) {
		zap.L().Error("unrecognized keyID for configured Vault transit key",
			zap.String("uid", uid),
			zap.String("keyID", req.KeyID),
			zap.String("keyVersion", keyVer))
		return nil, fmt.Errorf("/!\\ invalid keyID")
	}
	return s.decrypt(ctx, []byte(req.Ciphertext))
}

func (s *hvaultRemoteService) decrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	decryptkeypath := fmt.Sprintf("%s/decrypt/%s", s.TransitPath, s.Transitkey)
	encryptedPayload := map[string]interface{}{
		"ciphertext": string(ciphertext),
	}
	encryptedResponse, err := retryVaultOp(s, ctx, 3, retrySleep, func() (*api.Secret, error) {
		return s.Logical().WriteWithContext(ctx, decryptkeypath, encryptedPayload)
	})
	if err != nil {
		zap.L().Error("encryptedResponse: with error: " + err.Error())
		return nil, wrapOrReturnErr(err)
	}
	response, ok := encryptedResponse.Data["plaintext"].(string)
	if !ok {
		zap.L().Error("response: invalid response")
		return nil, errors.New("response: invalid response")
	}
	decodepayload, err := base64.StdEncoding.DecodeString(response)
	if err != nil {
		zap.L().Error("decodepayload: with error: " + err.Error())
		return nil, err
	}
	return decodepayload, nil
}

// Status performs a lightweight Vault Transit key read and updates health/KeyID state.
// It intentionally avoids token lookup-self on every call (kube-apiserver polls frequently);
// the Transit read itself requires a valid token, so an expired or revoked token surfaces as a
// failed read (after one re-login attempt in retryVaultOp) and is reported as unhealthy.
func (s *hvaultRemoteService) Status(ctx context.Context) (*service.StatusResponse, error) {
	key, err := s.GetTransitKey(ctx)
	if err != nil {
		zap.L().Error("ERROR:key: unable to find transit key", zap.Error(err))
		return s.createStatusResponse(healthNOK), err
	}
	latestKeyID := s.updateTransitKeyCache(key)
	if latestKeyID == "" {
		return s.createStatusResponse(healthNOK), errors.New("empty transit key ID")
	}
	zap.L().Debug("Key ID updated to: " + latestKeyID)
	return s.createStatusResponse(healthOK), nil
}

// Health verifies Vault token validity and a Transit encrypt/decrypt round-trip.
func (s *hvaultRemoteService) Health(ctx context.Context) error {
	if s.healthInterval > 0 {
		s.healthMu.Lock()
		defer s.healthMu.Unlock()
		if !s.lastHealthOK.IsZero() && time.Since(s.lastHealthOK) < s.healthInterval {
			return nil
		}
	}
	// check if it has valid token lease (Vault)
	err := s.CheckTokenValidity(ctx)
	if err != nil {
		return err
	}
	// check Encryption as Service functionality (transit)
	enc, err := s.encrypt(ctx, []byte(healthy))
	if err != nil {
		zap.L().Error("Health: encrypt failed: " + err.Error())
		return err
	}
	dec, err := s.decrypt(ctx, enc)
	if err != nil {
		return errors.New("health: decrypt failed: " + err.Error())
	}
	// decrypted plaintext does not match
	if healthy != string(dec) {
		return errors.New("health check failed: decrypt does not match")
	}
	s.lastHealthOK = time.Now()
	zap.L().Info("Health: Health check OK")
	return nil
}

func (s *hvaultRemoteService) createStatusResponse(healthz string) *service.StatusResponse {
	// creates status response ok/nok with latest key ID
	return &service.StatusResponse{
		Version: "v2",
		Healthz: healthz,
		KeyID:   s.getLatestKeyID(),
	}
}

func (s *hvaultRemoteService) GetTransitKey(ctx context.Context) (*api.Secret, error) {
	// retry read 3x with 150 millisec delay between them
	key, err := retryVaultOp(s, ctx, 3, retrySleep, func() (*api.Secret, error) {
		return s.Client.Logical().ReadWithContext(ctx, fmt.Sprintf("%s/keys/%s", s.TransitPath, s.Transitkey))
	})
	if err != nil {
		return nil, wrapOrReturnErr(err)
	}
	zap.L().Debug("Got transit key: " + fmt.Sprintf("%v", map[string]interface{}{
		"latest_version":         key.Data["latest_version"],
		"min_available_version":  key.Data["min_available_version"],
		"min_encryption_version": key.Data["min_encryption_version"],
		"min_decryption_version": key.Data["min_decryption_version"],
		"auto_rotate_period":     key.Data["auto_rotate_period"]}))
	return key, nil
}

// formatVaultValue converts numeric or string Vault API fields into a canonical string.
func formatVaultValue(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case json.Number:
		return val.String()
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", val)
	}
}

func parseVaultInt(v any) int {
	n, err := strconv.Atoi(formatVaultValue(v))
	if err != nil {
		return 0
	}
	return n
}

// extractVaultCiphertextVersion returns the key version N from a Vault ciphertext ("vault:vN:...").
func extractVaultCiphertextVersion(ct []byte) string {
	s := string(ct)
	if !strings.HasPrefix(s, "vault:v") {
		return ""
	}
	rest := strings.TrimPrefix(s, "vault:v")
	ver, _, ok := strings.Cut(rest, ":")
	if !ok {
		return ""
	}
	n, err := strconv.Atoi(ver)
	if err != nil || n <= 0 {
		return ""
	}
	return ver
}

// extractKeyIDVersion validates a Vault key ID ("kleidi-kms-plugin_<N>_<ts>") and returns "<N>".
func extractKeyIDVersion(id string) string {
	prefix := keyID + "_"
	if !strings.HasPrefix(id, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(id, prefix)
	ver, ts, ok := strings.Cut(rest, "_")
	if !ok || ts == "" {
		return ""
	}
	n, err := strconv.Atoi(ver)
	if err != nil || n <= 0 {
		return ""
	}
	return ver
}

func isValidVaultKeyID(id string) bool {
	return extractKeyIDVersion(id) != ""
}

func (s *hvaultRemoteService) updateTransitKeyCache(key *api.Secret) string {
	latestKeyID, byVersion := extractTransitKeyIDs(key)
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if latestKeyID != "" {
		s.LatestKeyID = latestKeyID
	}
	if len(byVersion) > 0 {
		s.knownKeyIDs = byVersion
	}
	return latestKeyID
}

func (s *hvaultRemoteService) keyIDForVersion(ctx context.Context, ver string) (string, error) {
	if ver == "" {
		return "", errors.New("empty transit key version")
	}
	s.keyMu.RLock()
	known, ok := s.knownKeyIDs[ver]
	s.keyMu.RUnlock()
	if ok && known != "" {
		return known, nil
	}

	if s.Client == nil {
		return "", fmt.Errorf("vault client not initialized for key version %s", ver)
	}
	key, err := s.GetTransitKey(ctx)
	if err != nil {
		return "", err
	}
	s.updateTransitKeyCache(key)

	s.keyMu.RLock()
	known, ok = s.knownKeyIDs[ver]
	s.keyMu.RUnlock()
	if !ok || known == "" {
		return "", fmt.Errorf("transit key version %s not found in Vault metadata", ver)
	}
	return known, nil
}

func (s *hvaultRemoteService) verifyKnownKeyID(ctx context.Context, reqKeyID, ver string) bool {
	known, err := s.keyIDForVersion(ctx, ver)
	return err == nil && known == reqKeyID
}

func extractTransitKeyIDs(key *api.Secret) (string, map[string]string) {
	if key == nil || key.Data == nil {
		return "", nil
	}
	rawKeys, ok := key.Data["keys"].(map[string]interface{})
	if !ok {
		return "", nil
	}
	byVersion := make(map[string]string, len(rawKeys))
	for ver, tsRaw := range rawKeys {
		ts := formatVaultValue(tsRaw)
		if ver == "" || ts == "" {
			continue
		}
		byVersion[ver] = fmt.Sprintf("%s_%s_%s", keyID, ver, ts)
	}
	latestVersion := formatVaultValue(key.Data["latest_version"])
	if latestVersion == "" {
		return "", byVersion
	}
	return byVersion[latestVersion], byVersion
}

func createLatestTransitKeyId(key *api.Secret) string {
	latest, _ := extractTransitKeyIDs(key)
	return latest
}

func (s *hvaultRemoteService) GetVaultToken(ctx context.Context) (*api.Secret, error) {
	// requires policy to have: "auth/token/lookup-self read and "auth/token/renew-self" update
	path := "auth/token/lookup-self"

	token, err := retryVaultOp(s, ctx, 3, retrySleep, func() (*api.Secret, error) {
		return s.Client.Logical().ReadWithContext(ctx, path)
	})
	if err != nil {
		return nil, wrapOrReturnErr(err)
	}
	return token, nil
}

func (s *hvaultRemoteService) CheckTokenValidity(ctx context.Context) error {
	token, err := s.GetVaultToken(ctx)
	if err != nil {
		zap.L().Error("Token: could not get token: " + err.Error())
		return err
	}

	creation_ttl := parseVaultInt(token.Data["creation_ttl"])
	ttl := parseVaultInt(token.Data["ttl"])

	zap.L().Debug("Token: " + fmt.Sprintf("%v", map[string]interface{}{
		"creation_ttl":     creation_ttl,
		"issue_time":       token.Data["issue_time"],
		"expire_time":      token.Data["expire_time"],
		"explicit_max_ttl": token.Data["explicit_max_ttl"],
		"ttl":              ttl,
	}))

	if ttl <= 0 || ttl > creation_ttl {
		zap.L().Error("Token TTL invalid; re-authentication required",
			zap.Int("ttl", ttl),
			zap.Int("creation_ttl", creation_ttl),
		)
		return ErrInvalidToken
	}
	// renew the token if it reached it's validity periods about 2/3rd
	if float32(ttl) <= float32(creation_ttl)-(float32(creation_ttl)*0.667) {
		// renew the token
		zap.L().Debug("Token near expiry, renewing the token.")
		err = s.RenewOwnToken(ctx, creation_ttl)
		if err != nil {
			zap.L().Error("Token renew failed: " + err.Error())
			return errors.New("token renew failed")
		}
		zap.L().Info("Token renew successful.")
		return nil
	}
	// no need for token renew
	zap.L().Debug("No need for token renew.")
	return nil
}

func (s *hvaultRemoteService) RenewOwnToken(ctx context.Context, creation_ttl int) error {
	// renews with the original creation_ttl
	path := "auth/token/renew-self"
	_, err := retryVaultOp(s, ctx, 3, retrySleep, func() (*api.Secret, error) {
		return s.Client.Logical().WriteWithContext(ctx, path, map[string]any{
			"increment": fmt.Sprintf("%ds", creation_ttl),
		})
	})
	if err != nil {
		return wrapOrReturnErr(err)
	}
	return nil
}

func (s *hvaultRemoteService) relogin(ctx context.Context) (*api.Secret, error) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()

	if s.Client == nil || s.ClientAuthMethod == nil {
		return nil, errors.New("vault auth method not configured")
	}
	s.refreshTLSIfChanged()
	authInfo, err := s.Client.Auth().Login(ctx, s.ClientAuthMethod)
	if err != nil {
		return nil, err
	}
	if authInfo == nil {
		return nil, errors.New("empty auth info returned on re-login")
	}
	return authInfo, nil
}

func (s *hvaultRemoteService) startTokenWatcher(authSecret *api.Secret) {
	if s.Client == nil || authSecret == nil || authSecret.Auth == nil || !authSecret.Auth.Renewable {
		return
	}
	stopCh := s.ensureStopCh()
	s.bgWg.Add(1)
	go s.runTokenWatcher(stopCh, authSecret)
}

func (s *hvaultRemoteService) runTokenWatcher(stopCh <-chan struct{}, initialSecret *api.Secret) {
	defer s.bgWg.Done()
	secret := initialSecret

	for {
		select {
		case <-stopCh:
			return
		default:
		}

		if secret == nil || secret.Auth == nil || !secret.Auth.Renewable {
			reauthCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			newSecret, err := s.relogin(reauthCtx)
			cancel()
			if err != nil {
				zap.L().Error("Vault background re-authentication failed", zap.Error(err))
				if !waitOrStop(stopCh, time.Second) {
					return
				}
				continue
			}
			secret = newSecret
			continue
		}

		watcher, err := s.Client.NewLifetimeWatcher(&api.LifetimeWatcherInput{
			Secret: secret,
		})
		if err != nil {
			zap.L().Error("Failed to initialize Vault token LifetimeWatcher", zap.Error(err))
			secret = nil
			if !waitOrStop(stopCh, time.Second) {
				return
			}
			continue
		}

		s.bgWg.Add(1)
		go func() {
			defer s.bgWg.Done()
			watcher.Start()
		}()
		stopped := s.watchRenewalEvents(stopCh, watcher)
		watcher.Stop()
		if stopped {
			return
		}
		secret = nil
	}
}

func (s *hvaultRemoteService) watchRenewalEvents(stopCh <-chan struct{}, watcher *api.LifetimeWatcher) bool {
	for {
		select {
		case <-stopCh:
			return true
		case renewal := <-watcher.RenewCh():
			if renewal != nil {
				zap.L().Info("Token renew successful.")
			}
		case err := <-watcher.DoneCh():
			if err != nil {
				zap.L().Warn("Vault token renewal watcher exited", zap.Error(err))
			}
			return false
		}
	}
}

func waitOrStop(stopCh <-chan struct{}, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-stopCh:
		return false
	case <-timer.C:
		return true
	}
}

func retryVaultOp[T any](s *hvaultRemoteService, ctx context.Context, amount int, sleepTime time.Duration, f func() (T, error)) (result T, err error) {
	// Retries operation f() "amount", times, with "sleepTime" in between them.
	// If operation cannot be performed due to e.g. expired login, try to login in again and retry.
	// Applicable wherever read/write call to Vault is performed.
	s.refreshTLSIfChanged()
	for i := 0; i < amount; i++ {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
			result, err = f()
			if err != nil {
				zap.L().Error("Got error: " + err.Error())
				wrappedErr := WrapVaultError(err.Error())
				if errors.Is(wrappedErr, ErrInvalidToken) && s.ClientAuthMethod != nil {
					if _, loginErr := s.relogin(ctx); loginErr != nil {
						zap.L().Error("Error: Could not relogin: " + loginErr.Error())
					} else {
						zap.L().Debug("Relogin succesful.")
					}
				} else if !isRetryableVaultErr(wrappedErr) {
					return result, err
				} // transient error: try calling f() again
			} else {
				// no error, no need to retry
				zap.L().Debug("Operation succeded on attempt " + fmt.Sprintf("%d", i+1))
				return result, nil
			}
			if i < amount-1 {
				timer := time.NewTimer(sleepTime)
				select {
				case <-ctx.Done():
					timer.Stop()
					return result, ctx.Err()
				case <-timer.C:
				}
			}
		}
	}
	return result, err
}

// isRetryableVaultErr reports whether a parsed Vault error is transient. Client errors
// (400, 403 other than invalid token, 404, ...) will not succeed on retry; 5xx, 429 and
// unparsed (e.g. network) errors may.
func isRetryableVaultErr(err error) bool {
	var hv *hVaultErr
	if !errors.As(err, &hv) {
		return true
	}
	return hv.StatusCode >= 500 || hv.StatusCode == 429 || hv.StatusCode == 0
}
