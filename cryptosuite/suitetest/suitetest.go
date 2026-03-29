// Package suitetest provides pre-wired signer and verifier pairs for use in
// tests across packages. Keys are generated fresh each call; do not commit keys.
package suitetest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"

	obs "github.com/srikrsna/obs/obs"
	"github.com/srikrsna/obs/obs/cryptosuite"
)

// Ed25519Pair holds a matched signer and verifier for Ed25519.
type Ed25519Pair struct {
	Signer   obs.Signer
	Verifier obs.Verifier
}

// NewEd25519Pair generates a fresh Ed25519 key pair and returns pre-configured
// signer and verifier. verificationMethod is the URI used in the proof.
func NewEd25519Pair(verificationMethod string) Ed25519Pair {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // only fails on broken randomness — acceptable in tests
	}
	return Ed25519Pair{
		Signer:   cryptosuite.Ed25519Signer(priv, verificationMethod),
		Verifier: cryptosuite.Ed25519Verifier(pub),
	}
}

// ECDSAPair holds a matched signer and verifier for ECDSA.
type ECDSAPair struct {
	Signer   obs.Signer
	Verifier obs.Verifier
}

// NewECDSAP256Pair generates a fresh ECDSA P-256 key pair.
func NewECDSAP256Pair(verificationMethod string) ECDSAPair {
	return newECDSAPair(elliptic.P256(), verificationMethod)
}

// NewECDSAP384Pair generates a fresh ECDSA P-384 key pair.
func NewECDSAP384Pair(verificationMethod string) ECDSAPair {
	return newECDSAPair(elliptic.P384(), verificationMethod)
}

func newECDSAPair(curve elliptic.Curve, verificationMethod string) ECDSAPair {
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	return ECDSAPair{
		Signer:   cryptosuite.ECDSASigner(priv, verificationMethod),
		Verifier: cryptosuite.ECDSAVerifier(&priv.PublicKey),
	}
}
