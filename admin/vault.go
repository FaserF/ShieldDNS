package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

var (
	vaultKeyOnce sync.Once
	vaultKey     []byte
	vaultKeyErr  error
)

// getVaultKey returns a 32-byte AES-256 key from SHIELDDNS_VAULT_KEY or a persistent key file.
func getVaultKey() ([]byte, error) {
	vaultKeyOnce.Do(func() {
		if envKey := os.Getenv("SHIELDDNS_VAULT_KEY"); envKey != "" {
			sum := sha256.Sum256([]byte(envKey))
			vaultKey = sum[:]
			return
		}
		keyPath := filepath.Join(os.TempDir(), "shielddns_vault.key")
		if dataDir := os.Getenv("SHIELDDNS_DATA_DIR"); dataDir != "" {
			keyPath = filepath.Join(dataDir, ".vault.key")
		}
		if raw, err := os.ReadFile(keyPath); err == nil && len(raw) >= 32 {
			vaultKey = raw[:32]
			return
		}
		generated := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, generated); err != nil {
			vaultKeyErr = fmt.Errorf("vault key generation failed: %w", err)
			return
		}
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			vaultKeyErr = fmt.Errorf("vault key directory creation failed: %w", err)
			return
		}
		f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if os.IsExist(err) {
				if raw, rerr := os.ReadFile(keyPath); rerr == nil && len(raw) >= 32 {
					vaultKey = raw[:32]
					return
				} else if rerr != nil {
					vaultKeyErr = fmt.Errorf("vault key read failed: %w", rerr)
					return
				}
			}
			vaultKeyErr = fmt.Errorf("vault key file creation failed: %w", err)
			return
		}
		if _, err := f.Write(generated); err != nil {
			_ = f.Close()
			vaultKeyErr = fmt.Errorf("vault key write failed: %w", err)
			return
		}
		if err := f.Close(); err != nil {
			vaultKeyErr = fmt.Errorf("vault key close failed: %w", err)
			return
		}
		vaultKey = generated
	})
	return vaultKey, vaultKeyErr
}

// EncryptSecret encrypts plaintext using AES-256-GCM and returns a base64 payload.
func EncryptSecret(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, err := getVaultKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("aes cipher init failed: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("gcm init failed: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("nonce generation failed: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret decrypts an AES-256-GCM payload produced by EncryptSecret.
func DecryptSecret(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	const prefix = "enc:v1:"
	if len(ciphertext) <= len(prefix) || ciphertext[:len(prefix)] != prefix {
		return "", errors.New("invalid encrypted secret format")
	}
	key, err := getVaultKey()
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(ciphertext[len(prefix):])
	if err != nil {
		return "", fmt.Errorf("base64 decode failed: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("aes cipher init failed: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("gcm init failed: %w", err)
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("secret decryption failed: %w", err)
	}
	return string(plain), nil
}
