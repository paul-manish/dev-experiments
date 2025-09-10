package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"time"
)

// For testing purposes - allows mocking time.Now
var timeNow = time.Now

// GetPassPhrase generates a deterministic passphrase based on the current GMT date
//
// Returns:
//   - A 32-byte (256-bit) passphrase derived from the current UTC date
//
// This function creates a reproducible passphrase that changes daily, based on
// the current GMT date in YYYY-MM-DD format. The deterministic nature allows
// the same passphrase to be generated on different systems on the same day,
// making it suitable for demonstration purposes or synchronized encryption
// between client and server without sharing secrets.
func GetPassPhrase() []byte {
	// Generate passphrase using current GMT date in format "YYYY-MM-DD"
	currentTime := timeNow().UTC()
	dateStr := currentTime.Format("2006-01-02") // ISO date format

	// Create a passphrase which is deterministic so that it can be used
	// both in server and client code.

	data := []byte("GMT_DATE:" + dateStr)
	// Hash combined data using SHA-256
	passphrase := sha256.Sum256(data)
	return passphrase[:]
}

// DeriveKey deterministically generates a key from passphrase and salt
// using HMAC-SHA512 and SHA256 from the core library
func DeriveKey(passphrase, salt []byte) ([]byte, error) {
	// Create HMAC-SHA512 with passphrase as key and salt as message
	mac := hmac.New(sha512.New, passphrase)
	mac.Write(salt)
	intermediateKey := mac.Sum(nil)

	// Use SHA256 to get final 32-byte key (AES-256)
	finalKey := sha256.Sum256(intermediateKey)

	// Stretch the key with multiple iterations for additional security
	stretchedKey := finalKey[:]
	for i := 0; i < 10000; i++ {
		h := sha256.New()
		h.Write(stretchedKey)
		h.Write(salt)
		h.Write(passphrase)
		stretchedKey = h.Sum(nil)
	}

	return stretchedKey, nil
}

// generateDEK creates a new random Data Encryption Key (DEK)
// It generates a cryptographically secure random 32-byte (256-bit) key
// suitable for AES-256 encryption
func generateDEK() ([]byte, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	return dek, nil
}

// encryptWithKey performs symmetric encryption using AES-GCM mode
// Parameters:
//   - key: The encryption key (should be 16, 24, or 32 bytes for AES-128, AES-192, or AES-256)
//   - data: The plaintext data to encrypt
//
// Returns:
//   - ciphertext: The encrypted data
//   - iv: The initialization vector (nonce) used for encryption
//   - err: Any error encountered during encryption
//
// AES-GCM provides both confidentiality and authenticity (authenticated encryption)
func encryptWithKey(key, data []byte) (ciphertext, iv []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return
	}
	iv = make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, iv); err != nil {
		return
	}
	ciphertext = gcm.Seal(nil, iv, data, nil)
	return
}

// decryptWithKey performs symmetric decryption using AES-GCM mode
// Parameters:
//   - key: The decryption key (must match the key used for encryption)
//   - ciphertext: The encrypted data to decrypt
//   - iv: The initialization vector (nonce) used during encryption
//
// Returns:
//   - The decrypted plaintext data or an error
//
// AES-GCM verifies data integrity during decryption and will return an error
// if the ciphertext has been tampered with or if the key is incorrect
func decryptWithKey(key, ciphertext, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("decryptWithKey failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("decryptWithKey failed")
	}
	return gcm.Open(nil, iv, ciphertext, nil)
}

// envelopeEncrypt implements envelope encryption (also known as key wrapping)
// Parameters:
//   - data: The plaintext data to encrypt
//   - passphrase: User-provided secret used to derive the Key Encryption Key (KEK)
//
// Returns:
//   - A colon-separated string containing all components needed for decryption
//   - Any error encountered during the encryption process
//
// Envelope encryption process:
// 1. Generate a random salt and derive a Key Encryption Key (KEK) from the passphrase
// 2. Generate a random Data Encryption Key (DEK)
// 3. Encrypt the actual data using the DEK
// 4. Encrypt the DEK using the KEK
// 5. Combine all components (salt, encrypted DEK, IVs) into a single string
//
// This approach provides several benefits:
// - The actual data encryption key (DEK) is randomly generated for each encryption
// - The KEK is derived from the user passphrase but never directly encrypts data
// - The passphrase is never stored, only a derived key
func envelopeEncrypt(data []byte, passphrase []byte) (string, error) {
	// Generate random salt for key derivation
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("encryption failed")
	}

	// Derive the Key Encryption Key (KEK) from the passphrase and salt
	kek, err := DeriveKey(passphrase, salt)
	if err != nil {
		return "", fmt.Errorf("encryption failed")
	}

	// Generate a random Data Encryption Key (DEK)
	dek, err := generateDEK()
	if err != nil {
		return "", fmt.Errorf("encryption failed")
	}

	// Encrypt the DEK with the KEK (key wrapping)
	encDEK, encDEKIV, err := encryptWithKey(kek, dek)
	if err != nil {
		return "", fmt.Errorf("encryption failed")
	}

	// Encrypt the actual data with the DEK
	encData, encDataIV, err := encryptWithKey(dek, data)
	if err != nil {
		return "", fmt.Errorf("encryption failed")
	}

	// Format: <b64(salt)>:<b64(encDEK)>:<b64(encDEKIV)>:<b64(encData)>:<b64(encDataIV)>
	return fmt.Sprintf("%s:%s:%s:%s:%s",
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(encDEK),
		base64.StdEncoding.EncodeToString(encDEKIV),
		base64.StdEncoding.EncodeToString(encData),
		base64.StdEncoding.EncodeToString(encDataIV),
	), nil
}

// envelopeDecrypt reverses the envelope encryption process
// Parameters:
//   - final: The complete encrypted envelope string from envelopeEncrypt
//   - passphrase: The same passphrase used during encryption
//
// Returns:
//   - The decrypted plaintext data or an error
//
// Envelope decryption process:
// 1. Split and decode all components from the envelope string
// 2. Derive the Key Encryption Key (KEK) using the passphrase and stored salt
// 3. Decrypt the Data Encryption Key (DEK) using the KEK
// 4. Use the decrypted DEK to decrypt the actual data
//
// Security features:
// - Authentication failure during DEK decryption indicates wrong passphrase
// - Authentication failure during data decryption indicates data corruption
func envelopeDecrypt(final string, passphrase []byte) ([]byte, error) {
	parts := strings.Split(final, ":")
	if len(parts) != 5 {
		return nil, fmt.Errorf("decryption failed")
	}

	var decodeErr bool

	// Properly decode each part with error handling
	salt, err := base64.StdEncoding.DecodeString(parts[0])
	decodeErr = decodeErr || (err != nil)

	encDEK, err := base64.StdEncoding.DecodeString(parts[1])
	decodeErr = decodeErr || (err != nil)

	encDEKIV, err := base64.StdEncoding.DecodeString(parts[2])
	decodeErr = decodeErr || (err != nil)

	encData, err := base64.StdEncoding.DecodeString(parts[3])
	decodeErr = decodeErr || (err != nil)

	encDataIV, err := base64.StdEncoding.DecodeString(parts[4])
	decodeErr = decodeErr || (err != nil)

	if decodeErr {
		return nil, fmt.Errorf("decryption failed")
	}

	// Derive the Key Encryption Key (KEK) from the passphrase and stored salt
	kek, err := DeriveKey(passphrase, salt)
	if err != nil {
		return nil, fmt.Errorf("decryption failed")
	}

	// Decrypt the Data Encryption Key (DEK) using the KEK
	dek, err := decryptWithKey(kek, encDEK, encDEKIV)
	if err != nil {
		return nil, fmt.Errorf("decryption failed")
	}

	// Decrypt the actual data using the DEK
	return decryptWithKey(dek, encData, encDataIV)
}

// main demonstrates the envelope encryption and decryption process
// It shows:
// 1. How to encrypt data using a passphrase with envelope encryption
// 2. The format of the encrypted envelope string
// 3. How to decrypt the data using the same passphrase
//
// This example generates a passphrase based on the current GMT date,
// which provides a daily-changing key for demonstration purposes
func main() {

	passphrase := GetPassPhrase()
	fmt.Println("Using generate passphrase:", string(passphrase))

	data := []byte("Hi, this is test phrase used to demonstrate envelope encryption. ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_{|}~")

	// Display the original plaintext data
	fmt.Println("Input Plain Data:", string(data))

	// Encrypt the data using envelope encryption
	final, err := envelopeEncrypt(data, passphrase)
	if err != nil {
		panic(err)
	}

	// Display the encrypted envelope string
	fmt.Println("Encrypted Envelope:", final)

	// Decrypt the data using the same passphrase
	plain, err := envelopeDecrypt(final, passphrase)
	if err != nil {
		panic(err)
	}

	// Display the decrypted plaintext data
	fmt.Println("Decrypted Data:", string(plain))

	fmt.Println("Original Data == Decrypted ?", bytes.Equal(data, plain))
}
