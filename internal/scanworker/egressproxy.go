package scanworker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// egressProxy is a loopback CONNECT-only forwarding proxy used by the scan
// sandbox. It deliberately does not inspect TLS or accept ordinary HTTP proxy
// requests; the isolated scanner may only open a tunnel to an allowlisted host.
type egressProxy struct {
	listener    net.Listener
	server      *http.Server
	allowed     map[string]bool
	dialContext func(ctx context.Context, network, address string) (net.Conn, error)
	connections chan struct{}
	mu          sync.Mutex
	closed      bool
	tunnels     map[net.Conn]struct{}
}

func startEgressProxy(ctx context.Context, allowedEgress []string) (*egressProxy, error) {
	allowed := map[string]bool{}
	for _, host := range allowedEgress {
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if host == "" || strings.ContainsAny(host, "/@") || net.ParseIP(host) != nil {
			return nil, fmt.Errorf("unsupported egress host %q", host)
		}
		allowed[net.JoinHostPort(host, "443")] = true
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("egress proxy requires at least one allowed host")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	proxy := &egressProxy{
		listener:    listener,
		allowed:     allowed,
		connections: make(chan struct{}, 16),
		tunnels:     map[net.Conn]struct{}{},
		dialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: 10 * time.Second}
			return dialer.DialContext(ctx, network, address)
		},
	}
	proxy.server = &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = proxy.Close()
	}()
	go func() { _ = proxy.server.Serve(listener) }()
	return proxy, nil
}

func (p *egressProxy) Addr() string {
	return p.listener.Addr().String()
}

func (p *egressProxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	tunnels := make([]net.Conn, 0, len(p.tunnels))
	for conn := range p.tunnels {
		tunnels = append(tunnels, conn)
	}
	p.mu.Unlock()
	for _, conn := range tunnels {
		_ = conn.Close()
	}
	return p.server.Close()
}

func connectTarget(r *http.Request) string {
	target := r.URL.Host
	if target == "" {
		target = r.Host
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || port != "443" {
		return ""
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	return net.JoinHostPort(host, "443")
}

func (p *egressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
		return
	}
	target := connectTarget(r)
	if target == "" || !p.allowed[target] {
		http.Error(w, "egress target denied", http.StatusForbidden)
		return
	}
	select {
	case p.connections <- struct{}{}:
	default:
		http.Error(w, "egress proxy connection limit reached", http.StatusServiceUnavailable)
		return
	}
	release := func() { <-p.connections }
	dialCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	upstream, err := p.dialContext(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		release()
		http.Error(w, "egress target unreachable", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		release()
		_ = upstream.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		release()
		_ = upstream.Close()
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		release()
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	p.tunnels[client] = struct{}{}
	p.mu.Unlock()
	deadline := time.Now().Add(5 * time.Minute)
	_ = client.SetDeadline(deadline)
	_ = upstream.SetDeadline(deadline)
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		release()
		p.mu.Lock()
		delete(p.tunnels, client)
		p.mu.Unlock()
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	go func() {
		tunnelConns(client, buffered.Reader, upstream)
		p.mu.Lock()
		delete(p.tunnels, client)
		p.mu.Unlock()
		release()
	}()
}

func tunnelConns(client net.Conn, clientReader *bufio.Reader, upstream net.Conn) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = client.Close()
			_ = upstream.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		closeBoth()
		wg.Done()
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		closeBoth()
		wg.Done()
	}()
	wg.Wait()
}
