package main

import (
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestGeneratePrivateKey(t *testing.T) {
	privKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("Failed to generate private key: %v", err)
	}
	if privKey == nil {
		t.Fatal("Private key is nil")
	}
	// Basic check: ensure public key can be derived
	pubKey := privKey.PubKey()
	if pubKey == nil {
		t.Fatal("Public key is nil")
	}
}
