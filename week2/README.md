# Week 2: Cryptographic Failures

## Overview

This week demonstrates cryptographic failures and how to properly implement cryptography in web applications. The exercises focus on password storage, data encryption, and secure key management.

## What are Cryptographic Failures?

Cryptographic failures occur when applications fail to properly protect sensitive data through encryption, use weak cryptographic algorithms, or misuse cryptographic functions. Common issues include:

- Using weak or deprecated hashing algorithms (MD5, SHA1)
- Storing passwords without proper salting and hashing
- Using hardcoded encryption keys
- Not encrypting sensitive data at rest
- Reusing initialization vectors (IVs)
- Using insecure random number generators

These failures can lead to:

- Password database compromise
- Sensitive data exposure
- Session hijacking
- Identity theft
- Regulatory violations (GDPR, PCI DSS)

## Exercises

### 1. Vulnerable Application

A simple user registration/login system that demonstrates **incorrect** cryptographic practices.

**Location**: `vulnerable/`

**To Run**:

```bash
cd vulnerable
docker-compose up
```

**Access**: http://localhost:3000

**Vulnerabilities Demonstrated**:

1. **Weak Password Hashing**: Uses MD5 without salt
2. **Plaintext Sensitive Data**: Stores credit card numbers in plaintext
3. **Hardcoded Keys**: Uses a hardcoded encryption key
4. **Insecure Encryption**: Uses ECB mode (deterministic encryption)

**Try These**:

- Register a user with password "password123"
- Check the browser console to see MD5 hash exposed
- Note that identical passwords produce identical hashes
- View stored data to see plaintext credit card numbers

**To Stop**:

```bash
docker-compose down
```

### 2. Secure Application

The same application with proper cryptographic implementations.

**Location**: `secure/`

**To Run**:

```bash
cd secure
docker-compose up
```

**Access**: http://localhost:3001

**Security Improvements**:

1. **Strong Password Hashing**: Uses scrypt with automatic salt generation
2. **Encrypted Sensitive Data**: Credit card numbers encrypted with AES-256-GCM
3. **Proper Key Management**: Uses environment variables for keys
4. **Secure Encryption**: Uses authenticated encryption (GCM mode)
5. **Unique IVs**: Generates unique initialization vectors for each encryption

**To Stop**:

```bash
docker-compose down
```

## Key Differences

### Vulnerable Version

- MD5 hashing (broken, fast to crack with rainbow tables)
- No salt (identical passwords produce identical hashes)
- Plaintext storage of sensitive data
- Hardcoded encryption keys in source code
- ECB mode encryption (deterministic, pattern-revealing)

### Secure Version

- scrypt hashing (memory-hard, resistant to GPU/ASIC attacks)
- Automatic salt generation and storage
- AES-256-GCM encryption for sensitive data
- Environment variable key management
- Authenticated encryption with unique IVs per encryption

## Best Practices to Prevent Cryptographic Failures

1. **Password Storage**:
   - Use modern, adaptive hashing algorithms: Argon2, scrypt, bcrypt, or PBKDF2
   - Never use fast hash functions (MD5, SHA1, SHA256) for passwords
   - Always use automatic salt generation
   - Configure appropriate work factors

2. **Data Encryption**:
   - Use AES-256 with GCM or ChaCha20-Poly1305 for authenticated encryption
   - Never use ECB mode
   - Generate unique IVs/nonces for each encryption operation
   - Use CSPRNG for random values

3. **Key Management**:
   - Never hardcode keys in source code
   - Use environment variables or key management services
   - Rotate keys periodically
   - Use hardware security modules (HSM) for high-value keys

4. **General Principles**:
   - Encrypt sensitive data at rest and in transit
   - Use TLS 1.2+ for all network communication
   - Don't implement your own cryptographic algorithms
   - Use well-vetted cryptographic libraries
   - Keep cryptographic libraries up to date

## Learning Objectives

After completing these exercises, you should understand:

1. Why fast hash functions are inappropriate for password storage
2. The importance of salt in password hashing
3. How to properly encrypt sensitive data with authenticated encryption
4. Why hardcoded keys are dangerous
5. The difference between encryption and hashing
6. How to use Node.js crypto module correctly

## Additional Resources

- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Node.js Crypto Documentation](https://nodejs.org/api/crypto.html)
