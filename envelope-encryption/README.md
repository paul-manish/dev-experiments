# Envelope Encryption

A Go implementation of envelope encryption (also known as key wrapping) for secure data protection.

## Overview

Envelope encryption is a cryptographic technique that uses two layers of encryption:

1. A Data Encryption Key (DEK) encrypts the actual data
2. A Key Encryption Key (KEK) encrypts the DEK

This approach provides several security benefits:
- The DEK is randomly generated for each encryption operation
- The KEK is derived from a user passphrase but never directly encrypts data
- The passphrase is never stored, only a derived key is used
- Compromising one encrypted message doesn't compromise others

## Features

- **Secure Key Derivation**: Uses HMAC-SHA512 and SHA256 with key stretching
- **Strong Encryption**: AES-256-GCM for authenticated encryption
- **Envelope Format**: Structured format containing all components needed for decryption
- **Dynamic Passphrase Generation**: Option to use GMT date for daily-changing passphrases
- **Comprehensive Testing**: Unit tests for all cryptographic functions

## How It Works

### Encryption Process

1. Generate a random salt and derive a Key Encryption Key (KEK) from the user passphrase
2. Generate a random Data Encryption Key (DEK)
3. Encrypt the actual data using the DEK
4. Encrypt the DEK using the KEK
5. Combine all components (salt, encrypted DEK, IVs) into a single string

### Decryption Process

1. Split and decode all components from the envelope string
2. Derive the Key Encryption Key (KEK) using the passphrase and stored salt
3. Decrypt the Data Encryption Key (DEK) using the KEK
4. Use the decrypted DEK to decrypt the actual data

## Usage

### Using GMT Date for Passphrase Generation

The application provides a built-in `GetPassPhrase()` function that generates a deterministic passphrase based on the current GMT date, which provides a daily-changing key:

```go
// Get a deterministic passphrase based on current GMT date
passphrase := GetPassPhrase()

// Use this passphrase for encryption/decryption
encryptedEnvelope, err := envelopeEncrypt(data, passphrase)
```

This approach is useful for:
- Creating time-limited encryption keys
- Implementing automatic key rotation
- Providing a simple way to synchronize keys across systems

Note: For production use, you should combine this with additional secret material.

## Envelope Format

The encrypted envelope is a colon-separated string with the following components:

```
<base64(salt)>:<base64(encDEK)>:<base64(encDEKIV)>:<base64(encData)>:<base64(encDataIV)>
```

Where:
- `salt`: Random salt used for key derivation
- `encDEK`: The encrypted Data Encryption Key
- `encDEKIV`: Initialization vector used for DEK encryption
- `encData`: The encrypted data
- `encDataIV`: Initialization vector used for data encryption

## Security Considerations

- Use a strong, high-entropy passphrase
- Store the passphrase securely (not in the code)
- The implementation uses key stretching to slow down brute force attacks
- AES-GCM provides authentication to detect tampering
- When using date-based passphrases, combine with additional secret material

## Building and Testing

```bash
# Initialize the module
cd envelope-encryption
go mod init envelope-encryption

# Run all tests
go test -v

# Run specific test
go test -v -run TestGetPassPhrase

# Run the example
go run envelope_encryption.go
```

### Test Coverage

The codebase includes comprehensive tests for all major functions:

- **TestDeriveKey**: Verifies key derivation produces consistent results and different inputs produce different keys
- **TestGenerateDEK**: Ensures DEK generation creates random keys of correct length
- **TestEncryptDecryptWithKey**: Tests the encryption and decryption functions work correctly together
- **TestEnvelopeEncryptDecrypt**: Validates the complete envelope encryption process
- **TestGetPassPhrase**: Confirms the passphrase generation function produces consistent results for the same date and different results across dates

The tests include mocking of time functions to ensure deterministic testing of date-based functionality.
