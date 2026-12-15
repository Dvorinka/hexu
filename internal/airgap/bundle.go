// Package airgap packs, signs, verifies, and imports Ed25519-signed
// offline bundles (hexu.airgap.v1) for air-gapped HEXU installations.
//
// A bundle is a .tar.gz containing manifest.json, signature.json
// (Ed25519 over the canonical manifest bytes), and files/... payloads.
// Verification is fail-closed: the signature over manifest.json is
// checked before any payload is trusted, archived payloads must match
// the manifest 1:1, and every SHA-256 digest must match.
package airgap

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Schema is the bundle manifest schema identifier.
const Schema = "hexu.airgap.v1"

// Bounds that keep export/verify/import from exhausting disk or memory.
const (
	defaultMaxFiles      = 10000
	defaultMaxFileBytes  = 512 << 20 // 512 MiB per file
	defaultMaxTotalBytes = 2 << 30   // 2 GiB total payload
	maxManifestBytes     = 16 << 20
	maxSignatureBytes    = 1 << 20
)

// ManifestFile describes one payload file in the bundle.
type ManifestFile struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// Manifest is the signed bundle manifest (canonical JSON bytes are signed).
type Manifest struct {
	Schema    string         `json:"schema"`
	CreatedAt time.Time      `json:"created_at"`
	KeyID     string         `json:"key_id"`
	Files     []ManifestFile `json:"files"`
}

// Signature is signature.json: an Ed25519 signature over manifest.json.
type Signature struct {
	Schema    string `json:"schema"`
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"` // "Ed25519"
	Signature string `json:"signature"` // base64
}

// KeyPair holds PEM-encoded Ed25519 keys.
type KeyPair struct {
	PublicKeyPEM  string `json:"public_key_pem"`
	PrivateKeyPEM string `json:"private_key_pem"`
	KeyID         string `json:"key_id"`
}

// ExportOptions controls ExportBundle.
type ExportOptions struct {
	SourceDir     string
	OutputPath    string
	PrivateKeyPEM string // PEM-encoded Ed25519 private key
	MaxFiles      int
	MaxFileBytes  int64
	MaxTotalBytes int64
	CreatedAt     time.Time // zero => now (UTC)
}

// GenerateKeyPair creates a new Ed25519 key pair. Keys are PEM-encoded
// (PKCS#8 private, PKIX public); KeyID is the SHA-256 hex of the raw
// public key bytes.
func GenerateKeyPair() (KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return KeyPair{}, fmt.Errorf("marshal private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return KeyPair{}, fmt.Errorf("marshal public key: %w", err)
	}
	return KeyPair{
		PublicKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		KeyID:         KeyIDForPublicKey(pub),
	}, nil
}

// KeyIDForPublicKey returns the SHA-256 hex digest of the raw 32-byte
// Ed25519 public key.
func KeyIDForPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256([]byte(pub))
	return hex.EncodeToString(sum[:])
}

func parsePrivateKey(pemStr string) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return nil, errors.New("private key is not valid PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Fall back to a raw 64-byte seed+public encoding.
		if len(block.Bytes) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(append([]byte(nil), block.Bytes...)), nil
		}
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not Ed25519")
	}
	return priv, nil
}

func parsePublicKey(pemStr string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(pemStr)
	if trimmed == "" {
		return nil, errors.New("public key is empty")
	}
	if !strings.Contains(trimmed, "-----BEGIN") {
		// Accept base64-encoded raw public key as a convenience.
		raw, err := base64.StdEncoding.DecodeString(trimmed)
		if err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
		if err == nil && len(raw) == ed25519.SeedSize {
			return ed25519.PublicKey(raw), nil
		}
		return nil, errors.New("public key is not valid PEM")
	}
	block, _ := pem.Decode([]byte(trimmed))
	if block == nil {
		return nil, errors.New("public key is not valid PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		if len(block.Bytes) == ed25519.PublicKeySize {
			return ed25519.PublicKey(append([]byte(nil), block.Bytes...)), nil
		}
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key is not Ed25519")
	}
	return pub, nil
}

func cleanRelPath(p string) (string, error) {
	p = filepath.ToSlash(p)
	if p == "" || p == "." || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return "", fmt.Errorf("invalid path %q", p)
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("path %q escapes bundle root", p)
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." || seg == "" {
			return "", fmt.Errorf("invalid path %q", p)
		}
	}
	return cleaned, nil
}

// ExportBundle packs SourceDir into a signed .tar.gz at OutputPath.
func ExportBundle(opts ExportOptions) (Manifest, error) {
	if opts.SourceDir == "" || opts.OutputPath == "" {
		return Manifest{}, errors.New("source dir and output path are required")
	}
	priv, err := parsePrivateKey(opts.PrivateKeyPEM)
	if err != nil {
		return Manifest{}, err
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultMaxFiles
	}
	maxFile := opts.MaxFileBytes
	if maxFile <= 0 {
		maxFile = defaultMaxFileBytes
	}
	maxTotal := opts.MaxTotalBytes
	if maxTotal <= 0 {
		maxTotal = defaultMaxTotalBytes
	}
	srcAbs, err := filepath.Abs(opts.SourceDir)
	if err != nil {
		return Manifest{}, err
	}
	info, err := os.Stat(srcAbs)
	if err != nil {
		return Manifest{}, err
	}
	if !info.IsDir() {
		return Manifest{}, fmt.Errorf("source %q is not a directory", opts.SourceDir)
	}

	type entry struct {
		rel string // slash-separated, relative to source
		abs string
	}
	var entries []entry
	var total int64
	walkErr := filepath.WalkDir(srcAbs, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q is not allowed in air-gap bundles", p)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular file %q is not allowed", p)
		}
		rel, err := filepath.Rel(srcAbs, p)
		if err != nil {
			return err
		}
		rel, err = cleanRelPath(rel)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Size() > maxFile {
			return fmt.Errorf("file %q exceeds %d byte limit", rel, maxFile)
		}
		total += fi.Size()
		if total > maxTotal {
			return fmt.Errorf("bundle exceeds %d byte total limit", maxTotal)
		}
		entries = append(entries, entry{rel: rel, abs: p})
		if len(entries) > maxFiles {
			return fmt.Errorf("bundle exceeds %d file limit", maxFiles)
		}
		return nil
	})
	if walkErr != nil {
		return Manifest{}, walkErr
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })

	// Hash payloads first so the manifest is complete before writing.
	manifest := Manifest{
		Schema:    Schema,
		CreatedAt: opts.CreatedAt.UTC(),
		KeyID:     KeyIDForPublicKey(priv.Public().(ed25519.PublicKey)),
		Files:     []ManifestFile{},
	}
	if manifest.CreatedAt.IsZero() {
		manifest.CreatedAt = time.Now().UTC()
	}
	type hashed struct {
		entry
		digest string
		size   int64
	}
	var payloads []hashed
	for _, e := range entries {
		f, err := os.Open(e.abs) //nolint:gosec // path validated under SourceDir
		if err != nil {
			return Manifest{}, err
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return Manifest{}, copyErr
		}
		if closeErr != nil {
			return Manifest{}, closeErr
		}
		digest := hex.EncodeToString(h.Sum(nil))
		manifest.Files = append(manifest.Files, ManifestFile{Path: e.rel, SizeBytes: n, SHA256: digest})
		payloads = append(payloads, hashed{entry: e, digest: digest, size: n})
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })

	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return Manifest{}, err
	}
	sig := Signature{
		Schema:    Schema,
		KeyID:     manifest.KeyID,
		Algorithm: "Ed25519",
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestBytes)),
	}
	sigBytes, err := json.Marshal(sig)
	if err != nil {
		return Manifest{}, err
	}

	out, err := os.Create(opts.OutputPath) //nolint:gosec // operator-chosen output path
	if err != nil {
		return Manifest{}, err
	}
	defer func() { _ = out.Close() }()
	gz, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		return Manifest{}, err
	}
	tw := tar.NewWriter(gz)
	write := func(name string, body []byte) error {
		hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), ModTime: manifest.CreatedAt}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(body)
		return err
	}
	if err := write("manifest.json", manifestBytes); err != nil {
		return Manifest{}, err
	}
	if err := write("signature.json", sigBytes); err != nil {
		return Manifest{}, err
	}
	byPath := make(map[string]hashed, len(payloads))
	for _, p := range payloads {
		byPath[p.rel] = p
	}
	for _, mf := range manifest.Files {
		p := byPath[mf.Path]
		data, err := os.ReadFile(p.abs) //nolint:gosec // validated above
		if err != nil {
			return Manifest{}, err
		}
		if int64(len(data)) != mf.SizeBytes {
			return Manifest{}, fmt.Errorf("file %q changed during export", mf.Path)
		}
		if err := write("files/"+mf.Path, data); err != nil {
			return Manifest{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, err
	}
	if err := gz.Close(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

type bundleContents struct {
	manifest    Manifest
	manifestRaw []byte
	signature   Signature
	files       map[string]ManifestFile // manifest path -> entry
	payloads    map[string][]byte       // manifest path -> bytes
}

// readBundle reads and structurally validates a bundle archive without
// trusting it: names must be clean relative paths, no symlinks/devices,
// sizes bounded, no duplicate entries.
func readBundle(bundlePath string) (bundleContents, error) {
	f, err := os.Open(bundlePath) //nolint:gosec // operator-chosen path
	if err != nil {
		return bundleContents{}, err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return bundleContents{}, fmt.Errorf("open bundle gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	var manifestRaw, sigRaw []byte
	payloads := map[string][]byte{}
	sizes := map[string]int64{}
	var total int64
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return bundleContents{}, fmt.Errorf("read bundle tar: %w", err)
		}
		name, err := cleanRelPath(hdr.Name)
		if err != nil {
			return bundleContents{}, err
		}
		if seen[name] {
			return bundleContents{}, fmt.Errorf("duplicate bundle entry %q", name)
		}
		seen[name] = true
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
			return bundleContents{}, fmt.Errorf("bundle entry %q is not a regular file", name)
		}
		limit := int64(defaultMaxFileBytes)
		switch name {
		case "manifest.json":
			limit = maxManifestBytes
		case "signature.json":
			limit = maxSignatureBytes
		}
		if hdr.Size < 0 || hdr.Size > limit {
			return bundleContents{}, fmt.Errorf("bundle entry %q exceeds size limit", name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil {
			return bundleContents{}, err
		}
		if int64(len(data)) != hdr.Size {
			return bundleContents{}, fmt.Errorf("bundle entry %q truncated", name)
		}
		switch name {
		case "manifest.json":
			manifestRaw = data
		case "signature.json":
			sigRaw = data
		default:
			if !strings.HasPrefix(name, "files/") {
				return bundleContents{}, fmt.Errorf("unexpected bundle entry %q", name)
			}
			rel := strings.TrimPrefix(name, "files/")
			if _, err := cleanRelPath(rel); err != nil {
				return bundleContents{}, err
			}
			total += int64(len(data))
			if total > defaultMaxTotalBytes {
				return bundleContents{}, errors.New("bundle payload exceeds total size limit")
			}
			payloads[rel] = data
			sizes[rel] = int64(len(data))
		}
	}
	if manifestRaw == nil {
		return bundleContents{}, errors.New("bundle missing manifest.json")
	}
	if sigRaw == nil {
		return bundleContents{}, errors.New("bundle missing signature.json")
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return bundleContents{}, fmt.Errorf("parse manifest.json: %w", err)
	}
	var sig Signature
	if err := json.Unmarshal(sigRaw, &sig); err != nil {
		return bundleContents{}, fmt.Errorf("parse signature.json: %w", err)
	}
	files := map[string]ManifestFile{}
	for _, mf := range manifest.Files {
		if _, dup := files[mf.Path]; dup {
			return bundleContents{}, fmt.Errorf("duplicate manifest entry %q", mf.Path)
		}
		files[mf.Path] = mf
	}
	return bundleContents{manifest: manifest, manifestRaw: manifestRaw, signature: sig, files: files, payloads: payloads}, nil
}

func verifyContents(c bundleContents, pub ed25519.PublicKey) error {
	if c.manifest.Schema != Schema {
		return fmt.Errorf("unsupported manifest schema %q", c.manifest.Schema)
	}
	if c.signature.Schema != Schema || c.signature.Algorithm != "Ed25519" {
		return errors.New("unsupported signature schema or algorithm")
	}
	if c.signature.KeyID != c.manifest.KeyID {
		return errors.New("signature key_id does not match manifest key_id")
	}
	if KeyIDForPublicKey(pub) != c.manifest.KeyID {
		return errors.New("public key does not match manifest key_id")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(c.signature.Signature)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return errors.New("signature has wrong length")
	}
	if !ed25519.Verify(pub, c.manifestRaw, sigBytes) {
		return errors.New("bundle signature verification failed")
	}
	// Payloads must match the manifest 1:1.
	if len(c.payloads) != len(c.files) {
		return fmt.Errorf("bundle payload count %d does not match manifest count %d", len(c.payloads), len(c.files))
	}
	for _, mf := range c.files {
		if _, err := cleanRelPath(mf.Path); err != nil {
			return err
		}
		data, ok := c.payloads[mf.Path]
		if !ok {
			return fmt.Errorf("manifest file %q missing from bundle", mf.Path)
		}
		if int64(len(data)) != mf.SizeBytes {
			return fmt.Errorf("file %q size mismatch: manifest %d, archive %d", mf.Path, mf.SizeBytes, len(data))
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != strings.ToLower(mf.SHA256) {
			return fmt.Errorf("file %q sha256 mismatch", mf.Path)
		}
	}
	for rel := range c.payloads {
		if _, ok := c.files[rel]; !ok {
			return fmt.Errorf("bundle file %q is not in manifest", rel)
		}
	}
	return nil
}

// VerifyBundle verifies the Ed25519 signature and every payload digest.
// It returns the verified manifest.
func VerifyBundle(bundlePath, publicKeyPEM string) (Manifest, error) {
	pub, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return Manifest{}, err
	}
	c, err := readBundle(bundlePath)
	if err != nil {
		return Manifest{}, err
	}
	if err := verifyContents(c, pub); err != nil {
		return Manifest{}, err
	}
	return c.manifest, nil
}

// ImportBundle verifies the bundle first, then writes verified payloads
// under destDir. Nothing is written when verification fails.
func ImportBundle(bundlePath, publicKeyPEM, destDir string) (Manifest, error) {
	pub, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return Manifest{}, err
	}
	c, err := readBundle(bundlePath)
	if err != nil {
		return Manifest{}, err
	}
	if err := verifyContents(c, pub); err != nil {
		return Manifest{}, err
	}
	if destDir == "" {
		return Manifest{}, errors.New("destination directory is required")
	}
	destAbs, err := filepath.Abs(destDir)
	if err != nil {
		return Manifest{}, err
	}
	// Deterministic order for stable behaviour.
	paths := make([]string, 0, len(c.files))
	for rel := range c.files {
		paths = append(paths, rel)
	}
	sort.Strings(paths)
	for _, rel := range paths {
		cleaned, err := cleanRelPath(rel)
		if err != nil {
			return Manifest{}, err
		}
		target := filepath.Join(destAbs, filepath.FromSlash(cleaned))
		relToDest, err := filepath.Rel(destAbs, target)
		if err != nil || relToDest == ".." || strings.HasPrefix(relToDest, ".."+string(filepath.Separator)) {
			return Manifest{}, fmt.Errorf("path %q escapes destination", rel)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return Manifest{}, err
		}
		data := c.payloads[rel]
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return Manifest{}, err
		}
	}
	return c.manifest, nil
}
