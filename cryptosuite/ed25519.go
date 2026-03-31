// Package cryptosuite provides built-in W3C Data Integrity cryptosuite
// implementations for signing and verifying OB3 credentials.
package cryptosuite

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/mr-tron/base58"
	obs "github.com/srikrsna/obs"
)

// Ed25519Signer returns an [obs.Signer] configured for Ed25519 with the
// eddsa-rdfc-2022 cryptosuite.
func Ed25519Signer(key ed25519.PrivateKey, verificationMethod string) obs.Signer {
	pub, _ := key.Public().(ed25519.PublicKey)
	return obs.Signer{
		Key:                key,
		Cryptosuite:        "eddsa-rdfc-2022",
		VerificationMethod: verificationMethod,
		JWTAlgorithm:       "EdDSA",
		KeyType:            "Ed25519VerificationKey2020",
		PublicKeyMultibase: "u" + base64.RawURLEncoding.EncodeToString(pub),
	}
}

type ed25519Verifier struct {
	key ed25519.PublicKey
}

// Ed25519Verifier returns an [obs.Verifier] for Ed25519 DataIntegrityProofs.
func Ed25519Verifier(key ed25519.PublicKey) obs.Verifier {
	return &ed25519Verifier{key: key}
}

func (v *ed25519Verifier) Verify(hashData []byte, p *obs.Proof) error {
	if len(p.ProofValue) == 0 || p.ProofValue[0] != 'z' {
		return errors.New("cryptosuite: proofValue must be base58-btc multibase (prefix 'z')")
	}
	sig, err := base58.Decode(p.ProofValue[1:])
	if err != nil {
		return fmt.Errorf("cryptosuite: decoding proofValue: %w", err)
	}
	if !ed25519.Verify(v.key, hashData, sig) {
		return errors.New("cryptosuite: Ed25519 signature verification failed")
	}
	return nil
}
