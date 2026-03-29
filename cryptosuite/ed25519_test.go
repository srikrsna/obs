package cryptosuite_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/mr-tron/base58"
	obs "github.com/srikrsna/obs/obs"
	"github.com/srikrsna/obs/obs/cryptosuite"
	"go.akshayshah.org/attest"
)

func TestEd25519Signer(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	attest.Ok(t, err)

	s := cryptosuite.Ed25519Signer(priv, "https://example.edu/keys/1")
	attest.Equal(t, s.Cryptosuite, "eddsa-rdfc-2022")
	attest.Equal(t, s.VerificationMethod, "https://example.edu/keys/1")
}

func TestEd25519SignVerifyRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	attest.Ok(t, err)

	s := cryptosuite.Ed25519Signer(priv, "https://example.edu/keys/1")
	verifier := cryptosuite.Ed25519Verifier(pub)

	hashData := make([]byte, 64)
	_, err = rand.Read(hashData)
	attest.Ok(t, err)

	sig, err := s.Key.Sign(rand.Reader, hashData, crypto.Hash(0))
	attest.Ok(t, err)

	p := &obs.Proof{ProofValue: "z" + base58.Encode(sig)}
	attest.Ok(t, verifier.Verify(hashData, p))
}

func TestEd25519VerifyRejectsTamperedData(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := cryptosuite.Ed25519Signer(priv, "https://example.edu/keys/1")
	verifier := cryptosuite.Ed25519Verifier(pub)

	hashData := make([]byte, 64)
	_, _ = rand.Read(hashData)

	sig, _ := s.Key.Sign(rand.Reader, hashData, crypto.Hash(0))
	p := &obs.Proof{ProofValue: "z" + base58.Encode(sig)}

	hashData[0] ^= 0x01
	attest.Error(t, verifier.Verify(hashData, p))
}
