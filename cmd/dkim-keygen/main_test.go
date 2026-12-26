package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The test binary behaves like dkim-keygen when this variable is set.
const runMainEnv = "DKIM_KEYGEN_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func keygen(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()

	var outBuf, errBuf strings.Builder
	cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func TestGenerate(t *testing.T) {
	for _, keyType := range []string{"rsa", "ed25519"} {
		filename := filepath.Join(t.TempDir(), "dkim.priv")

		record, stderr, err := keygen(t, "-t", keyType, "-b", "1024", "-f", filename)
		if err != nil {
			t.Fatalf("Failed to generate %v key: %v\n%v", keyType, err, stderr)
		}
		if prefix := "v=DKIM1; k=" + keyType + "; p="; !strings.HasPrefix(record, prefix) {
			t.Errorf("Expected record to start with %q, got: %v", prefix, record)
		}
		if fi, err := os.Stat(filename); err != nil {
			t.Errorf("Failed to stat key file: %v", err)
		} else if fi.Mode().Perm() != 0600 {
			t.Errorf("Expected key file permissions to be 0600, got %v", fi.Mode().Perm())
		}
	}
}

// The key type must not have to be specified again.
func TestRead(t *testing.T) {
	for _, keyType := range []string{"rsa", "ed25519"} {
		filename := filepath.Join(t.TempDir(), "dkim.priv")

		want, stderr, err := keygen(t, "-t", keyType, "-b", "1024", "-f", filename)
		if err != nil {
			t.Fatalf("Failed to generate %v key: %v\n%v", keyType, err, stderr)
		}
		got, stderr, err := keygen(t, "-y", "-f", filename)
		if err != nil {
			t.Errorf("Failed to read %v key: %v\n%v", keyType, err, stderr)
		} else if got != want {
			t.Errorf("Expected record of the key read to be\n%v\n but got\n%v", want, got)
		}
	}
}

func TestGenerate_existingFile(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "dkim.priv")
	if err := os.WriteFile(filename, []byte("precious"), 0644); err != nil {
		t.Fatalf("Failed to write file: %v", err)
	}

	if _, _, err := keygen(t, "-t", "ed25519", "-f", filename); err == nil {
		t.Error("Expected an error when the file already exists")
	}
	if b, err := os.ReadFile(filename); err != nil || string(b) != "precious" {
		t.Errorf("Expected existing file to be left alone, got: %q, %v", b, err)
	}
}

func TestRead_missingFile(t *testing.T) {
	_, stderr, err := keygen(t, "-y", "-f", filepath.Join(t.TempDir(), "missing"))
	if err == nil || !strings.Contains(stderr, "private key") {
		t.Errorf("Expected an error about the private key, got: %v\n%v", err, stderr)
	}
}

func TestRead_unsupportedKey(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}

	for _, key := range []any{ecdsaKey, x25519Key} {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("Failed to marshal key: %v", err)
		}
		filename := filepath.Join(t.TempDir(), "key")
		b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := os.WriteFile(filename, b, 0600); err != nil {
			t.Fatalf("Failed to write key: %v", err)
		}

		_, stderr, err := keygen(t, "-y", "-f", filename)
		if err == nil || !strings.Contains(stderr, "Unsupported") || strings.Contains(stderr, "panic") {
			t.Errorf("Expected an error for %T, got: %v\n%v", key, err, stderr)
		}
	}
}
