package image_test

import (
	"testing"

	obimage "github.com/srikrsna/obs/obs/image"
	"go.akshayshah.org/attest"
)

const minimalSVG = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100">
  <rect width="100" height="100" fill="red"/>
</svg>`

func TestBakeExtractSVG(t *testing.T) {
	credential := []byte(`{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["AchievementCredential"]}`)

	baked, err := obimage.BakeSVG([]byte(minimalSVG), credential)
	attest.Ok(t, err)
	attest.Subsequence(t, string(baked), "openbadges:assertion")

	extracted, err := obimage.ExtractSVG(baked)
	attest.Ok(t, err)
	attest.Equal(t, extracted, credential)
}

func TestExtractSVGNoCredential(t *testing.T) {
	_, err := obimage.ExtractSVG([]byte(minimalSVG))
	attest.Error(t, err)
}
