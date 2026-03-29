package jsonld

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/url"

	ld "github.com/piprate/json-gold/ld"
)

//go:embed contexts/*.json
var contextFS embed.FS

// bundledContexts maps canonical context URLs to their embedded file paths.
var bundledContexts = map[string]string{
	"https://www.w3.org/2018/credentials/v1":                     "contexts/credentials-v1.json",
	"https://www.w3.org/ns/credentials/v2":                       "contexts/credentials-v2.json",
	"https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json": "contexts/ob3-context-3.0.3.json",
	"https://w3id.org/security/data-integrity/v1":                "contexts/data-integrity-v1.json",
	"https://w3id.org/security/suites/ed25519-2020/v1":           "contexts/ed25519-2020-v1.json",
}

// Loader is a json-gold DocumentLoader backed by bundled contexts.
// It never makes network calls.
type Loader struct {
	extra map[string]json.RawMessage
}

// LoaderOption configures a Loader.
type LoaderOption func(*Loader)

// WithExtraContext registers an additional JSON-LD context document,
// identified by u, with the loader. doc must be valid JSON.
func WithExtraContext(u string, doc []byte) LoaderOption {
	return func(l *Loader) {
		l.extra[u] = json.RawMessage(doc)
	}
}

// NewLoader returns a Loader with the bundled OB3 contexts pre-loaded.
// Extra contexts can be added via WithExtraContext.
func NewLoader(opts ...LoaderOption) *Loader {
	l := &Loader{extra: make(map[string]json.RawMessage)}
	for _, o := range opts {
		o(l)
	}
	return l
}

// LoadDocument implements ld.DocumentLoader. It resolves context URLs from
// bundled embedded files or registered extra contexts. Unknown URLs return an
// error; no network calls are made.
func (l *Loader) LoadDocument(u string) (*ld.RemoteDocument, error) {
	parsed, err := url.Parse(u)
	if err != nil {
		return nil, fmt.Errorf("jsonld: invalid URL %q: %w", u, err)
	}
	parsed.Fragment = ""
	normalized := parsed.String()

	if raw, ok := l.extra[normalized]; ok {
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("jsonld: parsing extra context %q: %w", u, err)
		}
		return &ld.RemoteDocument{DocumentURL: u, Document: doc}, nil
	}

	if path, ok := bundledContexts[normalized]; ok {
		data, err := contextFS.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("jsonld: reading bundled context %q: %w", u, err)
		}
		var doc any
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("jsonld: parsing bundled context %q: %w", u, err)
		}
		return &ld.RemoteDocument{DocumentURL: u, Document: doc}, nil
	}

	return nil, fmt.Errorf("jsonld: unknown context URL %q (no network calls are made)", u)
}
