package telemetry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testEvents() []SIEMEvent {
	uid := "11111111-1111-1111-1111-111111111111"
	return []SIEMEvent{{
		ID: "22222222-2222-2222-2222-222222222222", OrgID: "33333333-3333-3333-3333-333333333333",
		UserID: &uid, ActorEmail: "ada@example.com", Action: "auth.login", Subject: "ada@example.com",
		Metadata: json.RawMessage(`{}`), CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}}
}

func TestSIEMWebhook(t *testing.T) {
	var gotBody []byte
	var gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-Hexu-Signature-256")
		w.WriteHeader(204)
	}))
	defer srv.Close()
	cfg := SIEMSinkConfig{Mode: "webhook", Endpoint: srv.URL, Secret: "s3cr3t", Headers: map[string]string{"X-Custom": "v"}}
	if err := DeliverSIEM(context.Background(), srv.Client(), cfg, testEvents()); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("s3cr3t"))
	mac.Write(gotBody)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != want {
		t.Fatalf("sig=%q want %q", gotSig, want)
	}
	var payload struct {
		Source string `json:"source"`
		Count  int    `json:"count"`
	}
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Source != "hexu" || payload.Count != 1 {
		t.Fatalf("payload %+v", payload)
	}
}

func TestSIEMOTLP(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(data, &got)
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("auth header %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	cfg := SIEMSinkConfig{Mode: "otlp_logs", Endpoint: srv.URL, Secret: "tok"}
	if err := DeliverSIEM(context.Background(), srv.Client(), cfg, testEvents()); err != nil {
		t.Fatal(err)
	}
	rl := got["resourceLogs"].([]any)[0].(map[string]any)
	sl := rl["scopeLogs"].([]any)[0].(map[string]any)
	records := sl["logRecords"].([]any)
	if len(records) != 1 {
		t.Fatalf("records=%d", len(records))
	}
}

func TestSIEMWebhookRejectsMetadataSSRF(t *testing.T) {
	cfg := SIEMSinkConfig{Mode: "webhook", Endpoint: "https://169.254.169.254/latest/meta-data/"}
	if err := DeliverSIEM(context.Background(), nil, cfg, testEvents()); err == nil {
		t.Fatal("metadata endpoint must be rejected")
	}
}

func TestSIEMSyslogTLS(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	gotCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		data, _ := io.ReadAll(conn)
		gotCh <- string(data)
	}()
	cfg := SIEMSinkConfig{
		Mode: "syslog_tls", Endpoint: ln.Addr().String(),
		TLSConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test server self-signed
	}
	if err := DeliverSIEM(context.Background(), nil, cfg, testEvents()); err != nil {
		t.Fatal(err)
	}
	got := <-gotCh
	if !strings.HasPrefix(got, "<14>1 2026-01-02T03:04:05Z hexu hexu-audit - auth.login") {
		t.Fatalf("frame: %q", got)
	}
	if !strings.Contains(got, `event_id="22222222`) {
		t.Fatalf("frame missing event id: %q", got)
	}
}

func TestFormatSyslogEscapes(t *testing.T) {
	e := testEvents()[0]
	e.Subject = "x"
	e.ActorEmail = `a"]b`
	frame := FormatSyslogFrame(e)
	if strings.Contains(frame, `a"]b`) {
		t.Fatalf("unescaped SD param: %s", frame)
	}
}
