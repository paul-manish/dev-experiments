package main

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// TestDeriveKey verifies that the key derivation function produces consistent results
// and that different inputs produce different keys
func TestDeriveKey(t *testing.T) {
	// Test case 1: Verify consistent output for the same input
	passphrase1 := []byte("test-passphrase")
	salt1 := []byte("test-salt-12345678")

	key1, err := DeriveKey(passphrase1, salt1)
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}

	key2, err := DeriveKey(passphrase1, salt1)
	if err != nil {
		t.Fatalf("DeriveKey failed on second call: %v", err)
	}

	if !bytes.Equal(key1, key2) {
		t.Errorf("DeriveKey did not produce consistent results for the same input")
	}

	// Test case 2: Different passphrase should produce different key
	passphrase2 := []byte("different-passphrase")
	key3, err := DeriveKey(passphrase2, salt1)
	if err != nil {
		t.Fatalf("DeriveKey failed with different passphrase: %v", err)
	}

	if bytes.Equal(key1, key3) {
		t.Errorf("DeriveKey produced the same key for different passphrases")
	}

	// Test case 3: Different salt should produce different key
	salt2 := []byte("different-salt-1234")
	key4, err := DeriveKey(passphrase1, salt2)
	if err != nil {
		t.Fatalf("DeriveKey failed with different salt: %v", err)
	}

	if bytes.Equal(key1, key4) {
		t.Errorf("DeriveKey produced the same key for different salts")
	}
}

// TestGenerateDEK verifies that the DEK generation function produces
// random keys of the correct length
func TestGenerateDEK(t *testing.T) {
	// Test case 1: Verify key length
	dek, err := generateDEK()
	if err != nil {
		t.Fatalf("generateDEK failed: %v", err)
	}

	expectedLength := 32 // 256 bits
	if len(dek) != expectedLength {
		t.Errorf("generateDEK produced key of length %d, expected %d", len(dek), expectedLength)
	}

	// Test case 2: Verify randomness (two keys should be different)
	dek2, err := generateDEK()
	if err != nil {
		t.Fatalf("generateDEK failed on second call: %v", err)
	}

	if bytes.Equal(dek, dek2) {
		t.Errorf("generateDEK produced identical keys in two consecutive calls")
	}
}

// TestEncryptDecryptWithKey verifies that the encryption and decryption functions
// work correctly together
func TestEncryptDecryptWithKey(t *testing.T) {
	// Test case 1: Encrypt and decrypt a simple message
	key := make([]byte, 32) // Use a zero key for deterministic testing
	plaintext := []byte("This is a test message for encryption and decryption")

	ciphertext, iv, err := encryptWithKey(key, plaintext)
	if err != nil {
		t.Fatalf("encryptWithKey failed: %v", err)
	}

	// Verify ciphertext is not the same as plaintext
	if bytes.Equal(ciphertext, plaintext) {
		t.Errorf("encryptWithKey did not actually encrypt the data")
	}

	// Decrypt and verify
	decrypted, err := decryptWithKey(key, ciphertext, iv)
	if err != nil {
		t.Fatalf("decryptWithKey failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decryptWithKey did not correctly decrypt the data")
	}

	// Test case 2: Decryption with wrong key should fail
	wrongKey := make([]byte, 32)
	wrongKey[0] = 1 // Make it different from the zero key

	_, err = decryptWithKey(wrongKey, ciphertext, iv)
	if err == nil {
		t.Errorf("decryptWithKey should have failed with wrong key but didn't")
	}

	// Test case 3: Decryption with tampered ciphertext should fail
	tamperedCiphertext := make([]byte, len(ciphertext))
	copy(tamperedCiphertext, ciphertext)
	if len(tamperedCiphertext) > 0 {
		tamperedCiphertext[0] ^= 0x01 // Flip a bit
	}

	_, err = decryptWithKey(key, tamperedCiphertext, iv)
	if err == nil {
		t.Errorf("decryptWithKey should have failed with tampered ciphertext but didn't")
	}
}

// TestEnvelopeEncryptDecrypt verifies the complete envelope encryption process
func TestEnvelopeEncryptDecrypt(t *testing.T) {
	// Test case 1: Basic encryption and decryption
	passphrase := []byte("test-passphrase-for-envelope")
	plaintext := []byte("This is a secret message for envelope encryption")

	envelope, err := envelopeEncrypt(plaintext, passphrase)
	if err != nil {
		t.Fatalf("envelopeEncrypt failed: %v", err)
	}

	// Verify envelope format (should have 5 base64-encoded parts)
	parts := strings.Split(envelope, ":")
	if len(parts) != 5 {
		t.Errorf("envelopeEncrypt produced envelope with %d parts, expected 5", len(parts))
	}

	// Verify each part is valid base64
	for i, part := range parts {
		_, err := base64.StdEncoding.DecodeString(part)
		if err != nil {
			t.Errorf("Part %d of envelope is not valid base64: %v", i, err)
		}
	}

	// Decrypt and verify
	decrypted, err := envelopeDecrypt(envelope, passphrase)
	if err != nil {
		t.Fatalf("envelopeDecrypt failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("envelopeDecrypt did not correctly decrypt the data")
	}

	// Test case 2: Decryption with wrong passphrase should fail
	wrongPassphrase := []byte("wrong-passphrase")
	_, err = envelopeDecrypt(envelope, wrongPassphrase)
	if err == nil {
		t.Errorf("envelopeDecrypt should have failed with wrong passphrase but didn't")
	}

	// Test case 3: Decryption with tampered envelope should fail
	parts = strings.Split(envelope, ":")
	if len(parts) >= 4 {
		// Tamper with the encrypted data part
		dataBytes, _ := base64.StdEncoding.DecodeString(parts[3])
		if len(dataBytes) > 0 {
			dataBytes[0] ^= 0x01 // Flip a bit
		}
		parts[3] = base64.StdEncoding.EncodeToString(dataBytes)
	}
	tamperedEnvelope := strings.Join(parts, ":")

	_, err = envelopeDecrypt(tamperedEnvelope, passphrase)
	if err == nil {
		t.Errorf("envelopeDecrypt should have failed with tampered envelope but didn't")
	}
}

// TestGetPassPhrase verifies that the passphrase generation function
// produces consistent results for the same date and different results across dates
func TestGetPassPhrase(t *testing.T) {
	// Save the original time.Now function and restore it after the test
	originalTimeNow := timeNow
	defer func() { timeNow = originalTimeNow }()

	// Mock the time.Now function to return a fixed time
	mockTime1 := time.Date(2023, 5, 15, 10, 30, 0, 0, time.UTC)
	timeNow = func() time.Time {
		return mockTime1
	}

	// Test case 1: Verify consistent output for the same date
	passphrase1 := GetPassPhrase()
	passphrase2 := GetPassPhrase()

	if !bytes.Equal(passphrase1, passphrase2) {
		t.Errorf("GetPassPhrase did not produce consistent results for the same date")
	}

	// Test case 2: Different date should produce different passphrase
	mockTime2 := time.Date(2023, 5, 16, 10, 30, 0, 0, time.UTC)
	timeNow = func() time.Time {
		return mockTime2
	}

	passphrase3 := GetPassPhrase()

	if bytes.Equal(passphrase1, passphrase3) {
		t.Errorf("GetPassPhrase produced the same passphrase for different dates")
	}

	// Test case 3: Verify passphrase length (should be 32 bytes for SHA-256)
	expectedLength := 32 // 256 bits
	if len(passphrase1) != expectedLength {
		t.Errorf("GetPassPhrase produced passphrase of length %d, expected %d", len(passphrase1), expectedLength)
	}
}

// Made with Bob
