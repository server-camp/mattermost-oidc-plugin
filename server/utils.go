package main

import (
	"crypto/rand"
	"encoding/hex"
)

// generateRandomKey generates a random hex-encoded key of the given byte length.
func generateRandomKey(length int) (string, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
