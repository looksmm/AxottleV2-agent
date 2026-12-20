package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Remnawave /keygen returns a fresh server certificate and private key per
// request. Only the CA and the panel's token verification key are stable.
type remnaCredential struct {
	CACert string `json:"caCertPem"`
	JWTKey string `json:"jwtPublicKey"`
	Cert   string `json:"nodeCertPem"`
	Key    string `json:"nodeKeyPem"`
}

func parseRemnaCredential(encoded string) (remnaCredential, bool) {
	var c remnaCredential
	if len(encoded) < 12 || len(encoded) > 16384 || !safeNodeSecret.MatchString(encoded) {
		return c, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || json.Unmarshal(b, &c) != nil || c.JWTKey == "" || c.CACert == "" {
		return c, false
	}
	return c, true
}

func compatibleRemnaCredential(stored, offered string) bool {
	a, ok := parseRemnaCredential(stored)
	if !ok {
		return false
	}
	b, ok := parseRemnaCredential(offered)
	if !ok || a.CACert != b.CACert || a.JWTKey != b.JWTKey {
		return false
	}
	block, rest := pem.Decode([]byte(b.CACert))
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return false
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	pair, err := tls.X509KeyPair([]byte(a.Cert), []byte(a.Key))
	if err != nil || len(pair.Certificate) != 1 {
		return false
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || cert.IsCA || time.Until(cert.NotAfter) < time.Hour {
		return false
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err == nil
}

var errNodeFiles = errors.New("каталог содержит другую конфигурацию: используйте привязку существующей ноды")

// Check both files before reusing a partial installation. Never overwrite an
// existing credential. Only the wizard can set the resume flag in the envelope.
func existingRemnaFiles(dir string, q installRemnaRequest, compose string, resume bool) (hasFiles bool, err error) {
	path := filepath.Join(dir, remnaComposeName)
	env := filepath.Join(dir, ".env")
	body, be := readBoundedRegularFile(path, 256<<10)
	data, de := readBoundedRegularFile(env, 20<<10)
	if errors.Is(be, os.ErrNotExist) && errors.Is(de, os.ErrNotExist) {
		return false, nil
	}
	if be != nil || de != nil || string(body) != compose {
		return false, errNodeFiles
	}
	for _, f := range []string{path, env} {
		info, e := os.Lstat(f)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || f == env && info.Mode().Perm()&0077 != 0 {
			return false, errNodeFiles
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(owner.Uid) != os.Geteuid() || owner.Nlink != 1 {
			return false, errNodeFiles
		}
	}
	prefix := "NODE_PORT=" + strconv.Itoa(int(q.Port)) + "\nSECRET_KEY="
	key, ok := strings.CutPrefix(string(data), prefix)
	if !ok || !strings.HasSuffix(key, "\n") {
		return false, errNodeFiles
	}
	key = strings.TrimSuffix(key, "\n")
	if key != q.Secret && (!resume || !compatibleRemnaCredential(key, q.Secret)) {
		return false, errNodeFiles
	}
	return true, nil
}
