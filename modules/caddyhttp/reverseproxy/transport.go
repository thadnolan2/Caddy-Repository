// Copyright 2015 Matthew Holt and Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package reverseproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"golang.org/x/net/http2"
)

func init() {
	caddy.RegisterModule(HTTPTransport{})
}

// HTTPTransport is a transport that uses HTTP.
type HTTPTransport struct {
	DialTimeout           caddy.Duration `json:"dial_timeout,omitempty"`
	DialFallbackDelay     caddy.Duration `json:"dial_fallback_delay,omitempty"`
	ResponseHeaderTimeout caddy.Duration `json:"response_header_timeout,omitempty"`
	ExpectContinueTimeout caddy.Duration `json:"expect_continue_timeout,omitempty"`
	MaxResponseHeaderSize int64          `json:"max_response_header_size,omitempty"`
	WriteBufferSize        int            `json:"write_buffer_size,omitempty"`
	ReadBufferSize         int            `json:"read_buffer_size,omitempty"`
	IdleConnTimeout       caddy.Duration `json:"idle_conn_timeout,omitempty"`
	MaxIdleConns          int            `json:"max_idle_conns,omitempty"`
	MaxIdleConnsPerHost   int            `json:"max_idle_conns_per_host,omitempty"`
	MaxConnsPerHost       int            `json:"max_conns_per_host,omitempty"`
	TLS                   *TLSConfig     `json:"tls,omitempty"`
	KeepAlive             *KeepAlive     `json:"keep_alive,omitempty"`
	Compression           *bool          `json:"compression,omitempty"`
	Versions              []string       `json:"versions,omitempty"`

	transport *http.Transport
}

// CaddyModule returns the Caddy module information.
func (HTTPTransport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.reverse_proxy.transport.http",
		New: func() caddy.DestructuredType { return new(HTTPTransport) },
	}
}

// Provision sets up the transport.
func (h *HTTPTransport) Provision(ctx caddy.Context) error {
	h.transport = &http.Transport{
		DialContext:            h.DialContext,
		DialTLSContext:         h.DialTLSContext,
		MaxIdleConns:           h.MaxIdleConns,
		MaxIdleConnsPerHost:    h.MaxIdleConnsPerHost,
		MaxConnsPerHost:        h.MaxConnsPerHost,
		IdleConnTimeout:        time.Duration(h.IdleConnTimeout),
		ResponseHeaderTimeout:  time.Duration(h.ResponseHeaderTimeout),
		ExpectContinueTimeout:  time.Duration(h.ExpectContinueTimeout),
		MaxResponseHeaderSize:  h.MaxResponseHeaderSize,
		WriteBufferSize:        h.WriteBufferSize,
		ReadBufferSize:         h.ReadBufferSize,
		DisableKeepAlives:      h.KeepAlive != nil && h.KeepAlive.Enabled != nil && !*h.KeepAlive.Enabled,
		DisableCompression:     h.Compression != nil && !*h.Compression,
	}

	if h.TLS != nil {
		var err error
		h.transport.TLSClientConfig, err = h.TLS.MakeTLSClientConfig(ctx)
		if err != nil {
			return err
		}
	}

	h2Enabled := true
	if len(h.Versions) > 0 {
		h2Enabled = false
		for _, v := range h.Versions {
			if v == "2" || v == "h2" {
				h2Enabled = true
				break
			}
		}
	}

	if h2Enabled && (h.KeepAlive == nil || h.KeepAlive.Enabled == nil || *h.KeepAlive.Enabled) {
		h2Trans, err := http2.ConfigureTransports(h.transport)
		if err != nil {
			return err
		}
		h2Trans.ReadIdleTimeout = 15 * time.Second
		h2Trans.PingTimeout = 5 * time.Second
	}

	return nil
}

// Cleanup cleans up the transport.
func (h *HTTPTransport) Cleanup() error {
	if h.transport != nil {
		h.transport.CloseIdleConnections()
	}
	return nil
}

// RoundTrip implements http.RoundTripper.
func (h *HTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) { 
	resp, err := h.transport.RoundTrip(req)
	if err != nil {
		if isHandshakeOrConnectionError(err) {
			h.transport.CloseIdleConnections()
		}
	}
	return resp, err
}

// DialContext dials the connection.
func (h *HTTPTransport) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:       time.Duration(h.DialTimeout),
		FallbackDelay: time.Duration(h.DialFallbackDelay),
	}
	if h.KeepAlive != nil {
		dialer.KeepAlive = time.Duration(h.KeepAlive.ProbeInterval)
	}
	return dialer.DialContext(ctx, network, address)
}

// DialTLSContext dials the TLS connection.
func (h *HTTPTransport) DialTLSContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := h.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	cfg := h.transport.TLSClientConfig
	if cfg == nil {
		cfg = new(tls.Config)
	}
	tlsConn := tls.Client(conn, cfg)
	err = tlsConn.HandshakeContext(ctx)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// TLSConfig holds TLS-related configuration for the transport.
type TLSConfig struct {
	RootCAPool               []string `json:"root_ca_pool,omitempty"`
	RootCAPEMs               []string `json:"root_ca_pems,omitempty"`
	ClientCertificateFile    string   `json:"client_certificate_file,omitempty"`
	ClientCertificateKeyFile string   `json:"client_certificate_key_file,omitempty"`
	InsecureSkipVerify       bool     `json:"insecure_skip_verify,omitempty"`
	HandshakeTimeout         caddy.Duration `json:"handshake_timeout,omitempty"`
	ServerName               string   `json:"server_name,omitempty"`
}

// MakeTLSClientConfig creates a tls.Config from the TLSConfig.
func (rt *TLSConfig) MakeTLSClientConfig(ctx caddy.Context) (*tls.Config, error) {
	if rt == nil {
		return nil, nil
	}

	cfg := new(tls.Config)

	if rt.ServerName != "" {
		cfg.ServerName = rt.ServerName
	}

	if rt.ClientCertificateFile != "" && rt.ClientCertificateKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(rt.ClientCertificateFile, rt.ClientCertificateKeyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}

	userInsecureSkipVerify := rt.InsecureSkipVerify
	cfg.InsecureSkipVerify = true

	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if userInsecureSkipVerify {
			return nil
		}

		var roots *x509.CertPool
		var err error
		if len(rt.RootCAPool) > 0 {
			roots = x509.NewCertPool()
			for _, caFile := range rt.RootCAPool {
				pem, err := os.ReadFile(caFile)
				if err != nil {
					return fmt.Errorf("failed to read root CA file %s: %w", caFile, err)
				}
				if !roots.AppendCertsFromPEM(pem) {
					return fmt.Errorf("failed to parse root CA from %s", caFile)
				}
			}
		} else if len(rt.RootCAPEMs) > 0 {
			roots = x509.NewCertPool()
			for _, pemStr := range rt.RootCAPEMs {
				if !roots.AppendCertsFromPEM([]byte(pemStr)) {
					return fmt.Errorf("failed to parse root CA PEM")
				}
			}
		} else {
			roots, err = x509.SystemCertPool()
			if err != nil {
				return fmt.Errorf("failed to load system cert pool: %w", err)
			}
		}

		serverName := state.ServerName
		if serverName == "" {
			serverName = cfg.ServerName
		}
		if host, _, err := net.SplitHostPort(serverName); err == nil {
			serverName = host
		}

		opts := x509.VerifyOptions{
			DNSName:       serverName,
			Intermediates: x509.NewCertPool(),
			Roots:         roots,
			CurrentTime:   time.Now(),
		}
		for _, cert := range state.PeerCertificates[1:] {
			opts.Intermediates.AddCert(cert)
		}
		_, err = state.PeerCertificates[0].Verify(opts)
		return err
	}

	return cfg, nil
}

// KeepAlive holds keep-alive configuration.
type KeepAlive struct {
	Enabled       *bool          `json:"enabled,omitempty"`
	ProbeInterval caddy.Duration `json:"probe_interval,omitempty"`
}

// UnmarshalCaddyfile deserializes Caddyfile tokens into h.
func (h *HTTPTransport) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { 
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "dial_timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				h.DialTimeout = caddy.Duration(val)
			case "dial_fallback_delay":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				h.DialFallbackDelay = caddy.Duration(val)
			case "response_header_timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				h.ResponseHeaderTimeout = caddy.Duration(val)
			case "expect_continue_timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				h.ExpectContinueTimeout = caddy.Duration(val)
			case "max_response_header_size":
				if !d.NextArg() {
					return d.ArgErr()
				}
				var size int64
				_, err := fmt.Sscan(d.Val(), &size)
				if err != nil {
					return err
				}
				h.MaxResponseHeaderSize = size
			case "write_buffer_size":
				if !d.NextArg() {
					return d.ArgErr()
				}
				var size int
				_, err := fmt.Sscan(d.Val(), &size)
				if err != nil {
					return err
				}
				h.WriteBufferSize = size
			case "read_buffer_size":
				if !d.NextArg() {
					return d.ArgErr()
				}
				var size int
				_, err := fmt.Sscan(d.Val(), &size)
				if err != nil {
					return err
				}
				h.ReadBufferSize = size
			case "idle_timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				h.IdleConnTimeout = caddy.Duration(val)
			case "max_idle_conns":
				if !d.NextArg() {
					return d.ArgErr()
				}
				var conns int
				_, err := fmt.Sscan(d.Val(), &conns)
				if err != nil {
					return err
				}
				h.MaxIdleConns = conns
			case "max_idle_conns_per_host":
				if !d.NextArg() {
					return d.ArgErr()
				}
				var conns int
				_, err := fmt.Sscan(d.Val(), &conns)
				if err != nil {
					return err
				}
				h.MaxIdleConnsPerHost = conns
			case "max_conns_per_host":
				if !d.NextArg() {
					return d.ArgErr()
				}
				var conns int
				_, err := fmt.Sscan(d.Val(), &conns)
				if err != nil {
					return err
				}
				h.MaxConnsPerHost = conns
			case "tls":
				if h.TLS == nil {
					h.TLS = new(TLSConfig)
				}
				if err := h.TLS.UnmarshalCaddyfile(d); err != nil {
					return err
				}
			case "keepalive":
				if h.KeepAlive == nil {
					h.KeepAlive = new(KeepAlive)
				}
				if err := h.KeepAlive.UnmarshalCaddyfile(d); err != nil {
					return err
				}
			case "compression":
				if !d.NextArg() {
					return d.ArgErr()
				}
				comp := d.Val() == "on" || d.Val() == "true"
				h.Compression = &comp
			case "versions":
				h.Versions = d.RemainingArgs()
			}
		}
	}
	return nil
}

// UnmarshalCaddyfile deserializes Caddyfile tokens into rt.
func (rt *TLSConfig) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { 
	for d.Next() {
		args := d.RemainingArgs()
		if len(args) > 0 {
			return nil
		}
		for d.NextBlock(0) {
			switch d.Val() {
			case "ca":
				rt.RootCAPool = d.RemainingArgs()
			case "ca_pem":
				rt.RootCAPEMs = d.RemainingArgs()
			case "client_certificate":
				args := d.RemainingArgs()
				if len(args) != 2 {
					return d.ArgErr()
				}
				rt.ClientCertificateFile = args[0]
				rt.ClientCertificateKeyFile = args[1]
			case "insecure_skip_verify":
				rt.InsecureSkipVerify = true
			case "handshake_timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				rt.HandshakeTimeout = caddy.Duration(val)
			case "server_name":
				if !d.NextArg() {
					return d.ArgErr()
				}
				rt.ServerName = d.Val()
			}
		}
	}
	return nil
}

// UnmarshalCaddyfile deserializes Caddyfile tokens into k.
func (k *KeepAlive) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { 
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "enabled":
				if !d.NextArg() {
					return d.ArgErr()
				}
				enabled := d.Val() == "on" || d.Val() == "true"
				k.Enabled = &enabled
			case "probe_interval":
				if !d.NextArg() {
					return d.ArgErr()
				}
				val, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return err
				}
				k.ProbeInterval = caddy.Duration(val)
			}
		}
	}
	return nil
}

func isHandshakeOrConnectionError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	if strings.Contains(errStr, "handshake") ||
		strings.Contains(errStr, "verification") ||
		strings.Contains(errStr, "certificate") ||
		strings.Contains(errStr, "x509") ||
		strings.Contains(errStr, "tls:") ||
		strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "EOF") ||
		strings.Contains(errStr, "closed network connection") {
		return true
	}
	return false
}

// Interface guards
var (
	_ caddy.Provisioner = (*HTTPTransport)(nil)
	_ http.RoundTripper = (*HTTPTransport)(nil)
)
