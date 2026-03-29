package image

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const openbadgesNS = "https://purl.imsglobal.org/ob/v3p0"

// BakeSVG injects the credential JSON as an <openbadges:assertion> element
// inside the root <svg> element and returns the resulting SVG.
func BakeSVG(svg []byte, credential []byte) ([]byte, error) {
	svgOpenEnd := findSVGOpenEnd(svg)
	if svgOpenEnd < 0 {
		return nil, errors.New("image/svg: could not locate opening <svg> tag")
	}

	assertionElem := fmt.Sprintf(
		"\n  <openbadges:assertion xmlns:openbadges=%q>%s</openbadges:assertion>",
		openbadgesNS,
		string(credential),
	)

	out := make([]byte, 0, len(svg)+len(assertionElem))
	out = append(out, svg[:svgOpenEnd]...)
	out = append(out, assertionElem...)
	out = append(out, svg[svgOpenEnd:]...)
	return out, nil
}

// ExtractSVG extracts the OB3 credential from an <openbadges:assertion>
// element. Returns an error if not found.
func ExtractSVG(svg []byte) ([]byte, error) {
	decoder := xml.NewDecoder(bytes.NewReader(svg))
	for {
		tok, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("image/svg: parsing XML: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "assertion" && start.Name.Space == openbadgesNS {
			var content string
			if err := decoder.DecodeElement(&content, &start); err != nil {
				return nil, fmt.Errorf("image/svg: decoding assertion element: %w", err)
			}
			return []byte(strings.TrimSpace(content)), nil
		}
	}
	return nil, errors.New("image/svg: no openbadges:assertion element found")
}

// findSVGOpenEnd returns the index immediately after the closing '>' of the
// root <svg ...> opening tag.
func findSVGOpenEnd(data []byte) int {
	inSVGTag := false
	for i := range data {
		if !inSVGTag && data[i] == '<' {
			// Check if this starts an <svg tag.
			rest := data[i:]
			if len(rest) >= 4 && string(rest[:4]) == "<svg" &&
				(len(rest) == 4 || rest[4] == ' ' || rest[4] == '\t' || rest[4] == '\n' || rest[4] == '>') {
				inSVGTag = true
			}
		}
		if inSVGTag && data[i] == '>' {
			return i + 1
		}
	}
	return -1
}
