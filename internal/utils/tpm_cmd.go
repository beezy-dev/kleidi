package utils

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	tpm2provider "github.com/beezy-dev/kleidi/v2/internal/providers/tpm2"
)

// RunTPMSubcommand executes operational TPM 2.0 CLI subcommands (`kleidi tpm ...`).
func RunTPMSubcommand(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kleidi tpm <init|rotate|export-srk|wrap-for-node|import-bundle|escrow-export|escrow-recover> [flags]")
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "init":
		return tpmInitCmd(rest)
	case "rotate":
		return tpmRotateCmd(rest)
	case "export-srk":
		return tpmExportSRKCmd(rest)
	case "wrap-for-node":
		return tpmWrapForNodeCmd(rest)
	case "import-bundle":
		return tpmImportBundleCmd(rest)
	case "escrow-export":
		return tpmEscrowExportCmd(rest)
	case "escrow-recover":
		return tpmEscrowRecoverCmd(rest)
	default:
		return fmt.Errorf("unknown tpm subcommand %q", sub)
	}
}

func tpmInitCmd(args []string) error {
	fs := flag.NewFlagSet("tpm init", flag.ContinueOnError)
	configPath := fs.String("configfile", "/opt/kleidi/config.json", "TPM 2.0 config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := tpm2provider.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	svc, err := tpm2provider.NewServiceWithConfig(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer func() { _ = svc.Close(context.Background()) }()

	resp, err := svc.Status(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("TPM2 initialized activeKeyID=%s healthz=%s\n", resp.KeyID, resp.Healthz)
	return nil
}

func tpmRotateCmd(args []string) error {
	fs := flag.NewFlagSet("tpm rotate", flag.ContinueOnError)
	configPath := fs.String("configfile", "/opt/kleidi/config.json", "TPM 2.0 config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := tpm2provider.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	svc, err := tpm2provider.NewServiceWithConfig(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer func() { _ = svc.Close(context.Background()) }()

	newKeyID, err := svc.Rotate(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("TPM2 rotated activeKeyID=%s\n", newKeyID)
	return nil
}

func tpmExportSRKCmd(args []string) error {
	fs := flag.NewFlagSet("tpm export-srk", flag.ContinueOnError)
	configPath := fs.String("configfile", "/opt/kleidi/config.json", "TPM 2.0 config file path")
	outPath := fs.String("out", "srk-public.json", "Output SRK public bundle path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := tpm2provider.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	bundle, err := tpm2provider.ExportSRKPublic(cfg)
	if err != nil {
		return err
	}
	if err := tpm2provider.WriteJSONFile(*outPath, bundle); err != nil {
		return err
	}
	fmt.Printf("Exported SRK public bundle handle=%s -> %s\n", bundle.Handle, *outPath)
	return nil
}

func tpmWrapForNodeCmd(args []string) error {
	fs := flag.NewFlagSet("tpm wrap-for-node", flag.ContinueOnError)
	configPath := fs.String("configfile", "/opt/kleidi/config.json", "Seed node TPM 2.0 config file path")
	srkPath := fs.String("target-srk", "", "Target node SRK public bundle JSON path")
	keyID := fs.String("key-id", "", "KeyID to wrap (defaults to active KeyID)")
	outPath := fs.String("out", "duplicate-bundle.json", "Output duplicate bundle path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *srkPath == "" {
		return errors.New("-target-srk is required")
	}

	cfg, err := tpm2provider.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	targetSRK, err := tpm2provider.ReadJSONFile[tpm2provider.SRKPublicBundle](*srkPath)
	if err != nil {
		return err
	}
	bundle, err := tpm2provider.WrapKeyForNode(cfg, *keyID, targetSRK)
	if err != nil {
		return err
	}
	if err := tpm2provider.WriteJSONFile(*outPath, bundle); err != nil {
		return err
	}
	fmt.Printf("Wrapped keyID=%s for target SRK -> %s\n", bundle.KeyID, *outPath)
	return nil
}

func tpmImportBundleCmd(args []string) error {
	fs := flag.NewFlagSet("tpm import-bundle", flag.ContinueOnError)
	configPath := fs.String("configfile", "/opt/kleidi/config.json", "Target node TPM 2.0 config file path")
	inPath := fs.String("in", "", "Input duplicate bundle JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" {
		return errors.New("-in is required")
	}

	cfg, err := tpm2provider.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	bundle, err := tpm2provider.ReadJSONFile[tpm2provider.DuplicateBundle](*inPath)
	if err != nil {
		return err
	}
	rec, err := tpm2provider.ImportDuplicateBundle(cfg, bundle)
	if err != nil {
		return err
	}
	fmt.Printf("Imported keyID=%s version=%d into %s\n", rec.KeyID, rec.Version, cfg.KeyDir)
	return nil
}

func resolvePassphrase(flagVal, envName string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if envName == "" {
		envName = "KLEIDI_ESCROW_PASSPHRASE"
	}
	if v := os.Getenv(envName); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("passphrase required via -passphrase or %s env var", envName)
}

func tpmEscrowExportCmd(args []string) error {
	fs := flag.NewFlagSet("tpm escrow-export", flag.ContinueOnError)
	configPath := fs.String("configfile", "/opt/kleidi/config.json", "TPM 2.0 config file path")
	keyID := fs.String("key-id", "", "KeyID to export (defaults to active KeyID)")
	passphrase := fs.String("passphrase", "", "Escrow passphrase (prefer -passphrase-env)")
	passphraseEnv := fs.String("passphrase-env", "KLEIDI_ESCROW_PASSPHRASE", "Env var containing escrow passphrase")
	outPath := fs.String("out", "escrow-bundle.json", "Output escrow bundle JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pass, err := resolvePassphrase(*passphrase, *passphraseEnv)
	if err != nil {
		return err
	}
	cfg, err := tpm2provider.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	bundle, err := tpm2provider.ExportEscrow(cfg, *keyID, pass)
	if err != nil {
		return err
	}
	if err := tpm2provider.WriteJSONFile(*outPath, bundle); err != nil {
		return err
	}
	fmt.Printf("Exported offline escrow for keyID=%s -> %s\n", bundle.KeyID, *outPath)
	return nil
}

func tpmEscrowRecoverCmd(args []string) error {
	fs := flag.NewFlagSet("tpm escrow-recover", flag.ContinueOnError)
	configPath := fs.String("configfile", "/opt/kleidi/config.json", "Replacement node TPM 2.0 config file path")
	inPath := fs.String("in", "", "Input escrow bundle JSON path")
	passphrase := fs.String("passphrase", "", "Escrow passphrase (prefer -passphrase-env)")
	passphraseEnv := fs.String("passphrase-env", "KLEIDI_ESCROW_PASSPHRASE", "Env var containing escrow passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" {
		return errors.New("-in is required")
	}

	pass, err := resolvePassphrase(*passphrase, *passphraseEnv)
	if err != nil {
		return err
	}
	cfg, err := tpm2provider.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	bundle, err := tpm2provider.ReadJSONFile[tpm2provider.EscrowBundle](*inPath)
	if err != nil {
		return err
	}
	rec, err := tpm2provider.RecoverFromEscrow(cfg, bundle, pass)
	if err != nil {
		return err
	}
	fmt.Printf("Recovered keyID=%s version=%d into %s\n", rec.KeyID, rec.Version, cfg.KeyDir)
	return nil
}
