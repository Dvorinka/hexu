package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/dvorinka/hexu/internal/airgap"
)

func runAirgap(args []string) error {
	if len(args) == 0 {
		airgapUsage()
		return fmt.Errorf("usage: hexu airgap <keygen|export|verify|import>")
	}
	switch args[0] {
	case "keygen":
		return airgapKeygen(args[1:])
	case "export":
		return airgapExport(args[1:])
	case "verify":
		return airgapVerify(args[1:])
	case "import":
		return airgapImport(args[1:])
	case "help", "-h", "--help":
		airgapUsage()
		return nil
	default:
		airgapUsage()
		return fmt.Errorf("unknown airgap command %q", args[0])
	}
}

func airgapUsage() {
	fmt.Fprint(os.Stderr, `Usage:
  hexu airgap keygen --out-dir <dir> [--force]
  hexu airgap export --source <dir> --out <bundle.tar.gz> --private-key <key.pem>
  hexu airgap verify --bundle <bundle.tar.gz> --public-key <key.pem>
  hexu airgap import --bundle <bundle.tar.gz> --public-key <key.pem> --dest <dir>
`)
}

func airgapKeygen(args []string) error {
	fs := flag.NewFlagSet("airgap keygen", flag.ContinueOnError)
	outDir := fs.String("out-dir", "", "directory for airgap-private.pem.airgap-public.pem")
	force := fs.Bool("force", false, "overwrite existing keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outDir == "" {
		airgapUsage()
		return fmt.Errorf("--out-dir is required")
	}
	privPath := *outDir + "/airgap-private.pem"
	pubPath := *outDir + "/airgap-public.pem"
	if !*force {
		for _, p := range []string{privPath, pubPath} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s already exists (use --force to overwrite)", p)
			}
		}
	}
	kp, err := airgap.GenerateKeyPair()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(privPath, []byte(kp.PrivateKeyPEM), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(kp.PublicKeyPEM), 0o600); err != nil {
		return err
	}
	fmt.Printf("Wrote %s and %s (key_id %s)\n", privPath, pubPath, kp.KeyID)
	return nil
}

func readKeyFile(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied CLI path
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func airgapExport(args []string) error {
	fs := flag.NewFlagSet("airgap export", flag.ContinueOnError)
	source := fs.String("source", "", "source directory to pack")
	out := fs.String("out", "", "output .tar.gz bundle path")
	privKey := fs.String("private-key", "", "PEM Ed25519 private key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *source == "" || *out == "" || *privKey == "" {
		airgapUsage()
		return fmt.Errorf("--source, --out and --private-key are required")
	}
	pemStr, err := readKeyFile(*privKey)
	if err != nil {
		return err
	}
	manifest, err := airgap.ExportBundle(airgap.ExportOptions{SourceDir: *source, OutputPath: *out, PrivateKeyPEM: pemStr})
	if err != nil {
		return err
	}
	fmt.Printf("Exported %s (%d files, key_id %s)\n", *out, len(manifest.Files), manifest.KeyID)
	return nil
}

func airgapVerify(args []string) error {
	fs := flag.NewFlagSet("airgap verify", flag.ContinueOnError)
	bundle := fs.String("bundle", "", "bundle .tar.gz path")
	pubKey := fs.String("public-key", "", "PEM Ed25519 public key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundle == "" || *pubKey == "" {
		airgapUsage()
		return fmt.Errorf("--bundle and --public-key are required")
	}
	pemStr, err := readKeyFile(*pubKey)
	if err != nil {
		return err
	}
	manifest, err := airgap.VerifyBundle(*bundle, pemStr)
	if err != nil {
		return &exitError{code: 1, msg: "verification failed: " + err.Error()}
	}
	b, _ := json.MarshalIndent(manifest, "", "  ")
	fmt.Printf("Bundle verified (%s, %d files, key_id %s)\n%s\n", manifest.Schema, len(manifest.Files), manifest.KeyID, b)
	return nil
}

func airgapImport(args []string) error {
	fs := flag.NewFlagSet("airgap import", flag.ContinueOnError)
	bundle := fs.String("bundle", "", "bundle .tar.gz path")
	pubKey := fs.String("public-key", "", "PEM Ed25519 public key file")
	dest := fs.String("dest", "", "destination directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundle == "" || *pubKey == "" || *dest == "" {
		airgapUsage()
		return fmt.Errorf("--bundle, --public-key and --dest are required")
	}
	pemStr, err := readKeyFile(*pubKey)
	if err != nil {
		return err
	}
	manifest, err := airgap.ImportBundle(*bundle, pemStr, *dest)
	if err != nil {
		return &exitError{code: 1, msg: "import failed: " + err.Error()}
	}
	fmt.Printf("Imported %s (%d files) into %s\n", manifest.Schema, len(manifest.Files), *dest)
	return nil
}
