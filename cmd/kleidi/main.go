/*
Forked from the KMSv2 mockup example
Source: https://github.com/kubernetes/kms.git
Apache 2.0 License
*/

package main

import (
	"flag"
	"os"

	"github.com/beezy-dev/kleidi/internal/logger"
	"github.com/beezy-dev/kleidi/internal/utils"
	"go.uber.org/zap"
)

var (
	kleidiVersion string
	zapLog        *zap.Logger
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "tpm" {
		zapLog = logger.CreateLogger(false)
		defer func() { _ = zapLog.Sync() }()
		zap.ReplaceGlobals(zapLog)
		if err := utils.RunTPMSubcommand(os.Args[2:]); err != nil {
			zap.L().Fatal("EXIT: tpm command failed: " + err.Error())
		}
		return
	}

	var (
		listenAddr         = flag.String("listen", "unix:///tmp/kleidi/kleidi-kms-plugin.socket", "gRPC listen address")
		socketModeFlag     = flag.String("socket-mode", "0600", "Unix socket file permissions (0600 or 0660)")
		providerService    = flag.String("provider", "softhsm", "KMS provider to connect to (hvault, softhsm, tpm, tpm2)")
		providerConfigFile = flag.String("configfile", "/opt/kleidi/config.json", "Provider config file path")
		metricsAddr        = flag.String("metrics-addr", "", "Optional HTTP listen address for Prometheus /metrics and /healthz (e.g. 127.0.0.1:9090)")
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

	provider, err := utils.ValidateProvider(*providerService)
	if err != nil {
		zap.L().Fatal("EXIT: flag -provider set to " + provider + " failed with error: " + err.Error())
	}

	providerConfig, err := utils.ValidateConfigfile(*providerConfigFile)
	if err != nil {
		zap.L().Fatal("EXIT: flag -configfile set to " + providerConfig + " failed with error: " + err.Error())
	}

	cfg := utils.RunConfig{
		ListenAddr:  addr,
		SocketMode:  socketMode,
		Provider:    provider,
		ConfigFile:  providerConfig,
		MetricsAddr: *metricsAddr,
		Debug:       *debugMode,
	}

	if err := utils.StartProvider(cfg); err != nil {
		zap.L().Fatal("EXIT: provider runtime failed: " + err.Error())
	}
}
