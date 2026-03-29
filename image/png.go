// Package image provides OB3 credential baking for PNG and SVG images.
package image

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
)

const (
	pngSignature      = "\x89PNG\r\n\x1a\n"
	chunkIEND         = "IEND"
	chunkITXT         = "iTXt"
	openbadgesKeyword = "openbadges"
)

// BakePNG inserts the credential JSON as an iTXt chunk with keyword
// "openbadges" before the IEND chunk and returns the resulting PNG.
func BakePNG(png []byte, credential []byte) ([]byte, error) {
	if !bytes.HasPrefix(png, []byte(pngSignature)) {
		return nil, errors.New("image/png: not a PNG file")
	}

	iendOffset := findChunkOffset(png, chunkIEND)
	if iendOffset < 0 {
		return nil, errors.New("image/png: IEND chunk not found")
	}

	chunk := buildITXtChunk(credential)
	out := make([]byte, 0, len(png)+len(chunk))
	out = append(out, png[:iendOffset]...)
	out = append(out, chunk...)
	out = append(out, png[iendOffset:]...)
	return out, nil
}

// ExtractPNG extracts the OB3 credential from an iTXt chunk with keyword
// "openbadges". Returns an error if not found.
func ExtractPNG(png []byte) ([]byte, error) {
	if !bytes.HasPrefix(png, []byte(pngSignature)) {
		return nil, errors.New("image/png: not a PNG file")
	}

	pos := 8 // skip PNG signature
	for pos+8 <= len(png) {
		length := int(binary.BigEndian.Uint32(png[pos:]))
		if pos+8+length > len(png) {
			break
		}
		chunkType := string(png[pos+4 : pos+8])
		chunkData := png[pos+8 : pos+8+length]

		if chunkType == chunkITXT {
			if cred, ok := parseITXtChunk(chunkData); ok {
				return cred, nil
			}
		}
		pos += 12 + length // 4 length + 4 type + data + 4 CRC
	}
	return nil, errors.New("image/png: no openbadges iTXt chunk found")
}

func buildITXtChunk(credential []byte) []byte {
	var data bytes.Buffer
	data.WriteString(openbadgesKeyword)
	data.WriteByte(0x00) // null terminator for keyword
	data.WriteByte(0x00) // compression flag: not compressed
	data.WriteByte(0x00) // compression method
	data.WriteByte(0x00) // language tag: empty, null-terminated
	data.WriteByte(0x00) // translated keyword: empty, null-terminated
	data.Write(credential)

	var chunk bytes.Buffer
	_ = binary.Write(&chunk, binary.BigEndian, uint32(data.Len())) //nolint:gosec // G115: PNG iTXt chunk data is always well under 4 GiB.
	chunk.WriteString(chunkITXT)
	chunk.Write(data.Bytes())

	crc := crc32.NewIEEE()
	crc.Write([]byte(chunkITXT))
	crc.Write(data.Bytes())
	_ = binary.Write(&chunk, binary.BigEndian, crc.Sum32())

	return chunk.Bytes()
}

func parseITXtChunk(data []byte) ([]byte, bool) {
	keyword := openbadgesKeyword + "\x00"
	if !bytes.HasPrefix(data, []byte(keyword)) {
		return nil, false
	}
	// Skip: keyword+null (11 bytes) + compression_flag (1) + compression_method (1) +
	// language_tag_null (1) + translated_keyword_null (1) = 15 bytes total.
	offset := len(keyword) + 4
	if offset >= len(data) {
		return nil, false
	}
	return data[offset:], true
}

func findChunkOffset(data []byte, chunkType string) int {
	pos := 8 // skip PNG signature
	for pos+8 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[pos:]))
		typ := string(data[pos+4 : pos+8])
		if typ == chunkType {
			return pos
		}
		if pos+12+length > len(data) {
			break
		}
		pos += 12 + length
	}
	return -1
}
