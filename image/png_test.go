package image_test

import (
	"bytes"
	"image"
	"image/color"
	stdpng "image/png"
	"testing"

	obimage "github.com/srikrsna/obs/obs/image"
	"go.akshayshah.org/attest"
)

func minimalPNG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var buf bytes.Buffer
	if err := stdpng.Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func TestBakeExtractPNG(t *testing.T) {
	credential := []byte(`{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","AchievementCredential"]}`)

	baked, err := obimage.BakePNG(minimalPNG(), credential)
	attest.Ok(t, err)

	extracted, err := obimage.ExtractPNG(baked)
	attest.Ok(t, err)
	attest.Equal(t, extracted, credential)
}

func TestExtractPNGNoCredential(t *testing.T) {
	_, err := obimage.ExtractPNG(minimalPNG())
	attest.Error(t, err)
}
