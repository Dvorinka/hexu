package scanworker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestEgressProxyRejectsNonConnectAndDisallowedTargets(t *testing.T) {
	proxy, err := startEgressProxy(context.Background(), []string{"api.osv.dev"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close() }()
	for _, tc := range []struct {
		name    string
		request string
		status  int
	}{
		{"ordinary http", "GET http://api.osv.dev/ HTTP/1.1\r\nHost: api.osv.dev\r\n\r\n", http.StatusMethodNotAllowed},
		{"other host", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", http.StatusForbidden},
		{"other port", "CONNECT api.osv.dev:80 HTTP/1.1\r\nHost: api.osv.dev:80\r\n\r\n", http.StatusForbidden},
		{"metadata ip", "CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", proxy.Addr(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if _, err := conn.Write([]byte(tc.request)); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
		})
	}
}

func TestEgressProxyTunnelsOnlyAfterAllowedConnect(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_, copyErr := io.Copy(conn, conn)
		acceptErr <- copyErr
	}()

	proxy, err := startEgressProxy(context.Background(), []string{"api.osv.dev"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close() }()
	proxy.dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "api.osv.dev:443" {
			return nil, fmt.Errorf("unexpected upstream %q", address)
		}
		dialer := &net.Dialer{}
		return dialer.DialContext(ctx, network, upstream.Addr().String())
	}

	conn, err := net.DialTimeout("tcp", proxy.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("CONNECT api.osv.dev:443 HTTP/1.1\r\nHost: api.osv.dev:443\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(reader, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("unexpected tunnel echo %q", buf)
	}
	_ = conn.Close()
	if err := <-acceptErr; err != nil && !strings.Contains(err.Error(), "closed") && err != io.EOF {
		t.Fatalf("upstream echo failure: %v", err)
	}
}

func TestStartEgressProxyRejectsUnsafeAllowlistEntries(t *testing.T) {
	for _, host := range []string{"", "169.254.169.254", "api.osv.dev/path", "user@api.osv.dev"} {
		proxy, err := startEgressProxy(context.Background(), []string{host})
		if err == nil {
			_ = proxy.Close()
			t.Fatalf("unsafe allowlist entry %q accepted", host)
		}
	}
}

func TestEgressProxyCloseTerminatesActiveTunnel(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()
	go func() {
		conn, err := upstream.Accept()
		if err == nil {
			defer func() { _ = conn.Close() }()
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	proxy, err := startEgressProxy(context.Background(), []string{"api.osv.dev"})
	if err != nil {
		t.Fatal(err)
	}
	proxy.dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialer := &net.Dialer{}
		return dialer.DialContext(ctx, network, upstream.Addr().String())
	}
	conn, err := net.DialTimeout("tcp", proxy.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("CONNECT api.osv.dev:443 HTTP/1.1\r\nHost: api.osv.dev:443\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	if err := proxy.Close(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("active tunnel survived proxy close")
	}
}
