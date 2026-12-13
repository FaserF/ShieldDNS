package main

import "testing"

func TestVaultEncryptDecrypt(t *testing.T) {
	t.Setenv("SHIELDDNS_VAULT_KEY", "test-vault-master-key-1234567890")
	secret := "super-secret-router-token-!@#"

	enc, err := EncryptSecret(secret)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}
	if enc == secret || enc == "" {
		t.Fatalf("expected encrypted string, got %q", enc)
	}

	dec, err := DecryptSecret(enc)
	if err != nil {
		t.Fatalf("DecryptSecret failed: %v", err)
	}
	if dec != secret {
		t.Fatalf("roundtrip mismatch: got %q, want %q", dec, secret)
	}

	if _, err := DecryptSecret("not-encrypted"); err == nil {
		t.Fatalf("expected error on invalid format")
	}
}
