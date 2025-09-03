package fuse

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"

	"github.com/pkg/errors"
)

// ParseEncryptionHeader parses encryption header from raw bytes
func ParseEncryptionHeader(data []byte) (*EncryptionHeader, error) {
	if len(data) < HeaderSize {
		return nil, errors.New("header data too short")
	}
	
	header := &EncryptionHeader{}
	
	// Parse magic number
	copy(header.Magic[:], data[0:4])
	if string(header.Magic[:]) != EncryptionMagic {
		return nil, errors.New("invalid encryption magic")
	}
	
	// Parse version
	header.Version = binary.LittleEndian.Uint32(data[4:8])
	if header.Version != HeaderVersion {
		return nil, fmt.Errorf("unsupported header version: %d", header.Version)
	}
	
	// Parse fields
	header.Algorithm = binary.LittleEndian.Uint32(data[8:12])
	copy(header.KeyID[:], data[12:44])
	copy(header.IV[:], data[44:60])
	header.FileSize = binary.LittleEndian.Uint64(data[60:68])
	header.BlockSize = binary.LittleEndian.Uint32(data[68:72])
	header.Checksum = binary.LittleEndian.Uint32(data[72:76])
	copy(header.Reserved[:], data[76:108])
	
	// Verify checksum
	expectedChecksum := crc32.ChecksumIEEE(data[0:72])
	if header.Checksum != expectedChecksum {
		return nil, errors.New("header checksum mismatch")
	}
	
	return header, nil
}

// SerializeEncryptionHeader converts encryption header to bytes
func SerializeEncryptionHeader(header *EncryptionHeader) []byte {
	data := make([]byte, HeaderSize)
	
	// Magic number
	copy(data[0:4], header.Magic[:])
	
	// Version
	binary.LittleEndian.PutUint32(data[4:8], header.Version)
	
	// Algorithm
	binary.LittleEndian.PutUint32(data[8:12], header.Algorithm)
	
	// Key ID
	copy(data[12:44], header.KeyID[:])
	
	// IV
	copy(data[44:60], header.IV[:])
	
	// File size
	binary.LittleEndian.PutUint64(data[60:68], header.FileSize)
	
	// Block size
	binary.LittleEndian.PutUint32(data[68:72], header.BlockSize)
	
	// Reserved space
	copy(data[76:108], header.Reserved[:])
	
	// Calculate and set checksum
	checksum := crc32.ChecksumIEEE(data[0:72])
	binary.LittleEndian.PutUint32(data[72:76], checksum)
	
	return data
}

// CreateEncryptionHeader creates a new encryption header
func CreateEncryptionHeader(keyID string, algorithm uint32, iv []byte, blockSize uint32) *EncryptionHeader {
	header := &EncryptionHeader{
		Magic:     [4]byte{'E', 'N', 'C', 'R'},
		Version:   HeaderVersion,
		Algorithm: algorithm,
		FileSize:  0, // Will be updated as file grows
		BlockSize: blockSize,
	}
	
	// Set key ID (truncate or pad to 32 bytes)
	copy(header.KeyID[:], []byte(keyID))
	
	// Set IV (truncate or pad to 16 bytes)
	if len(iv) > 16 {
		copy(header.IV[:], iv[:16])
	} else {
		copy(header.IV[:], iv)
	}
	
	return header
}

// AESGCMDecrypt decrypts data using AES-256-GCM
func AESGCMDecrypt(ciphertext, key, iv []byte, offset int64) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid key length for AES-256")
	}
	
	if len(ciphertext) < 16 { // At least 16 bytes for GCM tag
		return nil, errors.New("ciphertext too short")
	}
	
	// Create cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create AES cipher")
	}
	
	// Create GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM mode")
	}
	
	// Use offset to create unique nonce per block
	nonce := make([]byte, gcm.NonceSize())
	copy(nonce, iv)
	
	// XOR with offset to make nonce unique per block
	offsetBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(offsetBytes, uint64(offset))
	for i := 0; i < min(len(nonce), 8); i++ {
		nonce[i] ^= offsetBytes[i]
	}
	
	// Decrypt
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.Wrap(err, "decryption failed")
	}
	
	return plaintext, nil
}

// AESGCMEncrypt encrypts data using AES-256-GCM
func AESGCMEncrypt(plaintext, key, iv []byte, offset int64) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid key length for AES-256")
	}
	
	// Create cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create AES cipher")
	}
	
	// Create GCM mode
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM mode")
	}
	
	// Use offset to create unique nonce per block
	nonce := make([]byte, gcm.NonceSize())
	copy(nonce, iv)
	
	// XOR with offset to make nonce unique per block
	offsetBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(offsetBytes, uint64(offset))
	for i := 0; i < min(len(nonce), 8); i++ {
		nonce[i] ^= offsetBytes[i]
	}
	
	// Encrypt
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	
	return ciphertext, nil
}

// Implementation of encryption/decryption methods for CryptoFileHandle

// decryptBlock decrypts a block of data
func (fh *CryptoFileHandle) decryptBlock(data []byte, key []byte, iv []byte, offset int64) ([]byte, error) {
	switch fh.handle.Algorithm {
	case "AES256GCM":
		return AESGCMDecrypt(data, key, iv, offset)
	default:
		return nil, fmt.Errorf("unsupported encryption algorithm: %s", fh.handle.Algorithm)
	}
}

// encryptBlock encrypts a block of data
func (fh *CryptoFileHandle) encryptBlock(data []byte, key []byte, iv []byte, offset int64) ([]byte, error) {
	switch fh.handle.Algorithm {
	case "AES256GCM":
		return AESGCMEncrypt(data, key, iv, offset)
	default:
		return nil, fmt.Errorf("unsupported encryption algorithm: %s", fh.handle.Algorithm)
	}
}

// getOriginalFileSize reads the original file size from encryption header
func (fh *CryptoFileHandle) getOriginalFileSize() uint64 {
	// Seek to beginning
	fh.file.Seek(0, 0)
	
	// Read header
	headerBytes := make([]byte, HeaderSize)
	n, err := fh.file.Read(headerBytes)
	if err != nil || n < HeaderSize {
		return 0
	}
	
	header, err := ParseEncryptionHeader(headerBytes)
	if err != nil {
		return 0
	}
	
	return header.FileSize
}

// updateFileSizeInHeader updates the file size in the encryption header
func (fh *CryptoFileHandle) updateFileSizeInHeader(size int64) {
	// Read current header
	fh.file.Seek(0, 0)
	headerBytes := make([]byte, HeaderSize)
	n, err := fh.file.Read(headerBytes)
	if err != nil || n < HeaderSize {
		return
	}
	
	header, err := ParseEncryptionHeader(headerBytes)
	if err != nil {
		return
	}
	
	// Update file size
	header.FileSize = uint64(size)
	
	// Serialize updated header
	updatedHeader := SerializeEncryptionHeader(header)
	
	// Write back to file
	fh.file.Seek(0, 0)
	fh.file.Write(updatedHeader)
	fh.file.Sync()
}

// WriteEncryptionHeader writes encryption header to the beginning of a file
func WriteEncryptionHeader(file *os.File, header *EncryptionHeader) error {
	// Serialize header
	headerBytes := SerializeEncryptionHeader(header)
	
	// Write to file beginning
	_, err := file.WriteAt(headerBytes, 0)
	if err != nil {
		return errors.Wrap(err, "failed to write encryption header")
	}
	
	return file.Sync()
}

// Helper function for min operation
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// GenerateRandomBytes generates cryptographically secure random bytes
func GenerateRandomBytes(buf []byte) (int, error) {
	return rand.Read(buf)
}