package crypto

import (
	"crypto/rand"
	"io"
)

// GenerateRandomBytes generates n random bytes
func GenerateRandomBytes(b []byte) (int, error) {
	return io.ReadFull(rand.Reader, b)
}