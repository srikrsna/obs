package obs_test

import (
	"bytes"
	"context"
	"image"
	"image/color"
	stdpng "image/png"
	"strings"
	"testing"
	"time"

	obs "github.com/srikrsna/obs/obs"
	"github.com/srikrsna/obs/obs/cryptosuite/suitetest"
	obimage "github.com/srikrsna/obs/obs/image"
	"go.akshayshah.org/attest"
)

// minimalPNGBytes returns a 1x1 red PNG for baking tests.
func minimalPNGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var buf bytes.Buffer
	attest.Ok(t, stdpng.Encode(&buf, img))
	return buf.Bytes()
}

// minimalSVGBytes returns a minimal SVG for baking tests. Cannot fail.
func minimalSVGBytes() []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100">
  <rect width="100" height="100" fill="red"/>
</svg>`)
}

func TestFullPipelineEd25519(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	signed, err := issuer.Issue(context.Background(), testAchievementCredential())
	attest.Ok(t, err)

	credentialJSON, err := signed.JSONLD()
	attest.Ok(t, err)

	t.Run("JSONLD", func(t *testing.T) {
		attest.NotZero(t, credentialJSON)
	})

	t.Run("JWTVC", func(t *testing.T) {
		token, err := signed.JWTVC()
		attest.Ok(t, err)
		// Compact JWT serialization: header.payload.signature
		attest.Equal(t, strings.Count(token, "."), 2)
	})

	t.Run("BakePNG", func(t *testing.T) {
		baked, err := obimage.BakePNG(minimalPNGBytes(t), credentialJSON)
		attest.Ok(t, err)

		extracted, err := obimage.ExtractPNG(baked)
		attest.Ok(t, err)
		attest.Equal(t, extracted, credentialJSON)
	})

	t.Run("BakeSVG", func(t *testing.T) {
		baked, err := obimage.BakeSVG(minimalSVGBytes(), credentialJSON)
		attest.Ok(t, err)

		extracted, err := obimage.ExtractSVG(baked)
		attest.Ok(t, err)
		attest.Equal(t, extracted, credentialJSON)
	})
}

func TestFullPipelineECDSAP256(t *testing.T) {
	pair := suitetest.NewECDSAP256Pair("https://example.edu/keys/2")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	signed, err := issuer.Issue(context.Background(), testAchievementCredential())
	attest.Ok(t, err)

	t.Run("JSONLD", func(t *testing.T) {
		data, err := signed.JSONLD()
		attest.Ok(t, err)
		attest.NotZero(t, data)
	})

	t.Run("JWTVC", func(t *testing.T) {
		token, err := signed.JWTVC()
		attest.Ok(t, err)
		attest.Equal(t, strings.Count(token, "."), 2)
	})
}

func TestFullPipelineEndorsement(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	validUntil := obs.NewDateTime(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	cred := &obs.EndorsementCredential{
		ID:         "https://example.edu/endorsements/1",
		Name:       "Integration Endorsement",
		ValidFrom:  obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		ValidUntil: &validUntil,
		CredentialSubject: obs.EndorsementSubject{
			ID:                 "https://example.edu/credentials/integration-1",
			Type:               []string{"EndorsementSubject"},
			EndorsementComment: "Great credential.",
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	attest.Ok(t, err)

	data, err := signed.JSONLD()
	attest.Ok(t, err)
	attest.NotZero(t, data)
}
