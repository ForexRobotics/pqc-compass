// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Forex Robotics Co., Ltd.

// Test TLS server for PQC Compass integration tests (Go 1.24+ speaks X25519MLKEM768).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"log"
	"math/big"
	"net/http"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "")
	mode := flag.String("mode", "hybrid", "hybrid|classic|tls12")
	flag.Parse()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"localhost"}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	switch *mode {
	case "classic":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	case "tls12":
		cfg.MaxVersion = tls.VersionTLS12
	}
	srv := &http.Server{Addr: *addr, TLSConfig: cfg}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
