package jsonld_test

import (
	"testing"

	"github.com/srikrsna/obs/obs/internal/jsonld"
	"go.akshayshah.org/attest"
)

func TestLoaderResolvesOB3Context(t *testing.T) {
	loader := jsonld.NewLoader()
	doc, err := loader.LoadDocument("https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json")
	attest.Ok(t, err)
	attest.True(t, doc != nil && doc.Document != nil, attest.Sprint("expected non-nil document"))
}

func TestLoaderResolvesW3CContext(t *testing.T) {
	loader := jsonld.NewLoader()
	doc, err := loader.LoadDocument("https://www.w3.org/2018/credentials/v1")
	attest.Ok(t, err)
	attest.True(t, doc != nil && doc.Document != nil, attest.Sprint("expected non-nil document"))
}

func TestLoaderRejectsUnknownURL(t *testing.T) {
	loader := jsonld.NewLoader()
	_, err := loader.LoadDocument("https://example.com/unknown-context.json")
	attest.Error(t, err)
}

func TestLoaderResolvesExtraContext(t *testing.T) {
	extraDoc := []byte(`{"@context": {"ex": "https://example.com/ns#"}}`)
	loader := jsonld.NewLoader(
		jsonld.WithExtraContext("https://example.com/context.json", extraDoc),
	)
	doc, err := loader.LoadDocument("https://example.com/context.json")
	attest.Ok(t, err)
	attest.True(t, doc != nil, attest.Sprint("expected non-nil document"))
}
