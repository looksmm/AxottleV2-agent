package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testRemnaIssuer(t *testing.T) func(time.Time) remnaCredential {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	issue := func(cert *x509.Certificate, k *ecdsa.PrivateKey) string {
		b, err := x509.CreateCertificate(rand.Reader, cert, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}))
	}
	root := issue(ca, caKey)
	return func(exp time.Time) remnaCredential {
		k := key()
		b, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{Subject: pkix.Name{CommonName: "local-node"}, SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-4 * time.Hour), NotAfter: exp, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		return remnaCredential{CACert: root, JWTKey: "test-panel", Cert: issue(cert, k), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))}
	}
}

func TestRemnaResumeCredentials(t *testing.T) {
	gen := testRemnaIssuer(t)
	exp := time.Now().Add(24 * time.Hour)
	old, fresh := gen(exp), gen(exp)
	enc := func(c remnaCredential) string {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	foreign := testRemnaIssuer(t)(exp)
	forged := foreign
	forged.CACert = fresh.CACert
	badKey := old
	badKey.Key = fresh.Key
	wrongJWT := old
	wrongJWT.JWTKey = "other"
	for _, invalid := range []remnaCredential{foreign, forged, badKey, wrongJWT, gen(time.Now().Add(-time.Minute)), {}} {
		if compatibleRemnaCredential(enc(invalid), enc(fresh)) {
			t.Fatal("untrusted credential accepted")
		}
	}
	dir := t.TempDir()
	q := installRemnaRequest{Secret: enc(fresh), Port: 3000}
	body, err := nodeComposeBody(q)
	if err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(dir, ".env")
	stored := "NODE_PORT=3000\nSECRET_KEY=" + enc(old) + "\n"
	check := func(resume, exists, deny bool) {
		t.Helper()
		ok, err := existingRemnaFiles(dir, q, body, resume)
		if ok != exists || (err != nil) != deny {
			t.Fatal("unexpected file state", ok, err)
		}
	}
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check(true, false, false)
	write(env, stored)
	check(true, false, true)
	path := filepath.Join(dir, remnaComposeName)
	write(path, body)
	check(false, false, true)
	check(true, true, false)
	if b, err := os.ReadFile(env); err != nil || string(b) != stored {
		t.Fatal("credential overwritten")
	}
	write(path, body+"# changed")
	check(true, false, true)
	write(path, body)
	q.Port = 3100
	check(true, false, true)
	q.Port = 3000
	write(env, stored+"EXTRA=1\n")
	check(true, false, true)
	write(env, stored)
	if err := os.Chmod(env, 0644); err != nil {
		t.Fatal(err)
	}
	check(true, false, true)
	if err := os.Rename(env, env+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env+".real", env); err != nil {
		t.Fatal(err)
	}
	check(true, false, true)
}
