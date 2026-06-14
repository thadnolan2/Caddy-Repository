package reverseproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type dummyHandler struct{}

func (dummyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	return nil
}

func generateTestCert(t *testing.T, dnsName string) (tls.Certificate, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Caddy Test"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{dnsName},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	return cert, certPEM, nil
}

func TestReverseProxyCertificateRotation(t *testing.T) {
	certA, pemA, err := generateTestCert(t, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	certB, pemB, err := generateTestCert(t, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// Write cert A to a temp file that we will dynamically update
	caFile, err := os.CreateTemp("", "ca*.pem")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(caFile.Name())

	if _, err := caFile.Write(pemA); err != nil {
		t.Fatal(err)
	}
	caFile.Close()

	var certMu sync.RWMutex
	var currentCert tls.Certificate = certA

	// Start upstream TLS server
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	server.TLS = &tls.Config{
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certMu.RLock()
			defer certMu.RUnlock()
			return &currentCert, nil
		},
	}
	server.StartTLS()
	defer server.Close()

	// Parse upstream URL
	upstreamURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Create Caddy ReverseProxy handler
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	transport := &HTTPTransport{
		TLS: &TLSConfig{
			RootCAPool: []string{caFile.Name()},
		},
	}
	if err := transport.Provision(ctx); err != nil {
		t.Fatal(err)
	}

	handler := &Handler{
		Transport: transport,
		Upstreams: Upstreams{&Upstream{Dial: upstreamURL.Host}},
	}
	if err := handler.Provision(ctx); err != nil {
		t.Fatal(err)
	}

	// Send initial request (should succeed with cert A)
	req := httptest.NewRequest("GET", "https://localhost/", nil)
	rec := httptest.NewRecorder()
	err = handler.ServeHTTP(rec, req, dummyHandler{})
	if err != nil {
		t.Fatalf("Initial request failed: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", rec.Code)
	}

	// Update the CA file to include both pemA and pemB so the client trusts both
	if err := os.WriteFile(caFile.Name(), append(pemA, pemB...), 0644); err != nil {
		t.Fatal(err)
	}

	// Rotate the server certificate to cert B
	certMu.Lock()
	currentCert = certB
	certMu.Unlock()

	// Send subsequent requests under active concurrent load to simulate rotation
	var wg sync.WaitGroup
	errChan := make(chan error, 50)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "https://localhost/", nil)
			rec := httptest.NewRecorder()
			if err := handler.ServeHTTP(rec, req, dummyHandler{}); err != nil {
				errChan <- err
				return
			}
			if rec.Code != http.StatusOK {
				errChan <- fmt.Errorf("expected status 200, got %d", rec.Code)
			}
		}()
	}
	wg.Wait()
	close(errChan)

	for err := range errChan { 
		t.Errorf("Request failed during certificate rotation: %v", err)
	}
}
