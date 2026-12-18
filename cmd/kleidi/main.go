/*
Forked from the KMSv2 mockup example
Source: https://github.com/kubernetes/kms.git
Apache 2.0 License
*/

package main

import (
	"flag"
	"os"

	"github.com/beezy-dev/kleidi/v2/internal/logger"
	"github.com/beezy-dev/kleidi/v2/internal/utils"
	"go.uber.org/zap"
)

var (
	kleidiVersion string
	zapLog        *zap.Logger
)

func main() {
	if len(os.Args) > 1 {
		subcommands := map[string]func([]string) error{
			"tpm":     utils.RunTPMSubcommand,
			"encrypt": utils.RunEncryptSubcommand,
			"decrypt": utils.RunDecryptSubcommand,
			"status":  utils.RunStatusSubcommand,
		}
		if runSub, ok := subcommands[os.Args[1]]; ok {
			zapLog = logger.CreateLogger(false)
			defer func() { _ = zapLog.Sync() }()
			zap.ReplaceGlobals(zapLog)
			if err := runSub(os.Args[2:]); err != nil {
				zap.L().Fatal("EXIT: " + os.Args[1] + " command failed: " + err.Error())
			}
			return
		}
	}

	var (
		listenAddr         = flag.String("listen", "unix:///tmp/kleidi/kleidi-kms-plugin.socket", "gRPC listen address")
		socketModeFlag     = flag.String("socket-mode", "0600", "Unix socket file permissions (0600 or 0660)")
		serverMode         = flag.String("mode", "kmsv2", "Server API mode: kmsv2, standalone, or both")
		providerService    = flag.String("provider", "softhsm", "KMS provider to connect to (hvault, softhsm, tpm, tpm2)")
		providerConfigFile = flag.String("configfile", "/opt/kleidi/config.json", "Provider config file path")
		metricsAddr        = flag.String("metrics-addr", "", "Optional HTTP listen address for Prometheus /metrics and /healthz (e.g. 127.0.0.1:9090)")
		otlpEndpoint       = flag.String("otlp-endpoint", "", "Optional OTLP trace collector endpoint (e.g. 127.0.0.1:4317 or http://127.0.0.1:4318; falls back to OTEL_EXPORTER_OTLP_ENDPOINT)")
		otlpProtocol       = flag.String("otlp-protocol", "", "OTLP trace protocol: grpc or http (default: grpc or OTEL_EXPORTER_OTLP_PROTOCOL)")
		otlpInsecure       = flag.Bool("otlp-insecure", false, "Disable TLS for OTLP trace export (inferred automatically for http:// endpoints)")
		debugMode          = flag.Bool("debugmode", false, "Enable debug mode")
	)

	flag.Parse()
	zapLog = logger.CreateLogger(*debugMode)
	defer func() { _ = zapLog.Sync() }()
	zap.ReplaceGlobals(zapLog)

	zap.L().Info("Kleidi v" + kleidiVersion + ", KMS Provider Plugin for Kubernetes. " +
		"License Apache 2.0 - https://github.com/beezy-dev/kleidi")

	addr, err := utils.ValidateListenAddr(*listenAddr)
	if err != nil {
		zap.L().Fatal("EXIT: flag -listen set to " + *listenAddr + " failed with error: " + err.Error())
	}

	socketMode, err := utils.ValidateSocketMode(*socketModeFlag)
	if err != nil {
		zap.L().Fatal("EXIT: flag -socket-mode failed with error: " + err.Error())
	}

	// Stale socket cleanup is handled by the server on startup (kmsv2.Server.Run).

	mode, err := utils.ValidateMode(*serverMode)
	if err != nil {
		zap.L().Fatal("EXIT: flag -mode failed with error: " + err.Error())
	}

	provider, err := utils.ValidateProvider(*providerService)
	if err != nil {
		zap.L().Fatal("EXIT: flag -provider set to " + provider + " failed with error: " + err.Error())
	}

	providerConfig, err := utils.ValidateConfigfile(*providerConfigFile)
	if err != nil {
		zap.L().Fatal("EXIT: flag -configfile set to " + providerConfig + " failed with error: " + err.Error())
	}

	cfg := utils.RunConfig{
		ListenAddr:   addr,
		SocketMode:   socketMode,
		Mode:         mode,
		Provider:     provider,
		ConfigFile:   providerConfig,
		MetricsAddr:  *metricsAddr,
		OTLPEndpoint: *otlpEndpoint,
		OTLPProtocol: *otlpProtocol,
		OTLPInsecure: *otlpInsecure,
		Version:      kleidiVersion,
		Debug:        *debugMode,
	}

	if err := utils.StartProvider(cfg); err != nil {
		zap.L().Fatal("EXIT: provider runtime failed: " + err.Error())
	}
}
