package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestEncryptDecryptBackupRoundTrip(t *testing.T) {
	payload := []byte(`{"version":"2.0","rules":["example.com"]}`)
	if IsBackupEncrypted(payload) {
		t.Fatal("plaintext should not be detected as encrypted")
	}

	enc, err := EncryptBackup(payload, "s3cr3t-pass!")
	if err != nil {
		t.Fatalf("EncryptBackup failed: %v", err)
	}
	if !IsBackupEncrypted(enc) {
		t.Fatal("encrypted blob missing SDNS_ENCRYPT magic")
	}

	dec, err := DecryptBackup(enc, "s3cr3t-pass!")
	if err != nil {
		t.Fatalf("DecryptBackup failed: %v", err)
	}
	if !bytes.Equal(dec, payload) {
		t.Fatalf("round-trip mismatch: got %q, want %q", dec, payload)
	}

	if _, err := DecryptBackup(enc, "wrong-pass"); err == nil {
		t.Fatal("expected error with wrong password")
	}
	if _, err := DecryptBackup([]byte("not-encrypted"), "pw"); err == nil {
		t.Fatal("expected error on non-encrypted input")
	}
	if _, err := DecryptBackup([]byte(BackupMagic+"short"), "pw"); err == nil {
		t.Fatal("expected error on truncated ciphertext")
	}
}

func TestApplyPrivacyLevels(t *testing.T) {
	oldDataDir := DataDir
	DataDir = t.TempDir()
	defer func() { DataDir = oldDataDir }()

	if ApplyPrivacyLevel(nil, 1, "192.0.2.10") {
		t.Fatal("nil query must return false")
	}

	q0 := &Query{Domain: "example.com", ClientIP: "192.0.2.10", ClientAlias: "laptop"}
	if !ApplyPrivacyLevel(q0, 0, "192.0.2.10") || q0.Domain != "example.com" {
		t.Fatalf("level 0 should leave query intact: %+v", q0)
	}

	q1 := &Query{Domain: "example.com", ClientIP: "192.0.2.10", ClientAlias: "laptop"}
	if !ApplyPrivacyLevel(q1, 1, "192.0.2.10") {
		t.Fatal("level 1 should persist query")
	}
	if q1.ClientAlias != "" || !strings.HasPrefix(q1.Domain, "h-") || !strings.HasSuffix(q1.Domain, ".redacted") {
		t.Fatalf("level 1 unexpected redaction: %+v", q1)
	}
	if q1.Domain != HashDomainForPrivacy("example.com") {
		t.Fatal("HashDomainForPrivacy must be deterministic")
	}

	q2 := &Query{Domain: "example.com", ClientIP: "192.0.2.10", ClientAlias: "laptop"}
	if !ApplyPrivacyLevel(q2, 2, "192.0.2.10") || q2.Domain != "redacted" || q2.ClientIP != "redacted" {
		t.Fatalf("level 2 unexpected redaction: %+v", q2)
	}

	q3 := &Query{Domain: "example.com"}
	if ApplyPrivacyLevel(q3, 3, "192.0.2.10") {
		t.Fatal("level 3 must return false (counters only)")
	}
}
