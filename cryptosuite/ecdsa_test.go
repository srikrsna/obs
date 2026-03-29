package cryptosuite_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/mr-tron/base58"
	obs "github.com/srikrsna/obs/obs"
	"github.com/srikrsna/obs/obs/cryptosuite"
	"go.akshayshah.org/attest"
)

func TestECDSASigner(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	attest.Ok(t, err)

	s := cryptosuite.ECDSASigner(priv, "https://example.edu/keys/2")
	attest.Equal(t, s.Cryptosuite, "ecdsa-rdfc-2019")
	attest.Equal(t, s.VerificationMethod, "https://example.edu/keys/2")
}

func TestECDSAP256SignVerifyRoundTrip(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	attest.Ok(t, err)

	s := cryptosuite.ECDSASigner(priv, "https://example.edu/keys/2")
	verifier := cryptosuite.ECDSAVerifier(&priv.PublicKey)

	hashData := make([]byte, 64)
	_, _ = rand.Read(hashData)

	sig, err := s.Key.Sign(rand.Reader, hashData, crypto.Hash(0))
	attest.Ok(t, err)

	p := &obs.Proof{ProofValue: "z" + base58.Encode(sig)}
	attest.Ok(t, verifier.Verify(hashData, p))
}

func TestECDSAP384SignVerifyRoundTrip(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	attest.Ok(t, err)

	s := cryptosuite.ECDSASigner(priv, "https://example.edu/keys/3")
	verifier := cryptosuite.ECDSAVerifier(&priv.PublicKey)

	hashData := make([]byte, 64)
	_, _ = rand.Read(hashData)

	sig, _ := s.Key.Sign(rand.Reader, hashData, crypto.Hash(0))
	p := &obs.Proof{ProofValue: "z" + base58.Encode(sig)}
	attest.Ok(t, verifier.Verify(hashData, p))
}

func TestECDSAVerifyRejectsTamperedData(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s := cryptosuite.ECDSASigner(priv, "https://example.edu/keys/2")
	verifier := cryptosuite.ECDSAVerifier(&priv.PublicKey)

	hashData := make([]byte, 64)
	_, _ = rand.Read(hashData)

	sig, _ := s.Key.Sign(rand.Reader, hashData, crypto.Hash(0))
	p := &obs.Proof{ProofValue: "z" + base58.Encode(sig)}

	hashData[0] ^= 0x01
	attest.Error(t, verifier.Verify(hashData, p))
}
