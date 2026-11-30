package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
)

const maxDecodeDepth = 2

type decodeCandidate struct {
	Kind string
	Data []byte
}

var (
	reB64 = regexp.MustCompile(`[A-Za-z0-9+/=_-]{48,}`)
	reHex = regexp.MustCompile(`[0-9a-fA-F]{64,}`)
)

// decodeCandidates extracts plausible payloads embedded in data: long
// base64 tokens, long hex blobs, and single-byte-XOR text gated on a
// suspicious-context keyword. Everything is bounded (count + size).
func decodeCandidates(data []byte) []decodeCandidate {
	var out []decodeCandidate
	seen := map[[32]byte]struct{}{}
	add := func(kind string, b []byte) {
		if len(b) < 16 || len(b) > 1<<20 {
			return
		}
		sum := sha256.Sum256(b)
		if _, ok := seen[sum]; ok {
			return
		}
		seen[sum] = struct{}{}
		out = append(out, decodeCandidate{Kind: kind, Data: b})
	}

	// Base64 tokens.
	for _, tok := range reB64.FindAll(data, 24) {
		if len(out) >= 8 {
			break
		}
		s := strings.Trim(string(tok), "=")
		s = strings.ReplaceAll(s, "-", "+")
		s = strings.ReplaceAll(s, "_", "/")
		for len(s)%4 != 0 {
			s += "="
		}
		decoded, err := base64.StdEncoding.DecodeString(s)
		if err != nil || !mostlyPrintable(decoded) {
			continue
		}
		add("decoded:b64", decoded)
	}

	// Hex blobs.
	for _, tok := range reHex.FindAll(data, 24) {
		if len(out) >= 12 {
			break
		}
		if len(tok)%2 != 0 {
			tok = tok[:len(tok)-1]
		}
		decoded, err := hex.DecodeString(string(tok))
		if err != nil || !mostlyPrintable(decoded) {
			continue
		}
		add("decoded:hex", decoded)
	}

	// Single-byte XOR, gated: sample a prefix and look for marker words.
	sample := data
	if len(sample) > 64<<10 {
		sample = sample[:64<<10]
	}
	lower := strings.ToLower(string(sample))
	if strings.Contains(lower, "xor") || strings.Contains(lower, "decode") || strings.Contains(lower, "payload") || strings.Contains(lower, "obfusc") || strings.Contains(lower, "shellcode") {
		for key := byte(1); key != 0; key++ {
			decodedSample := xorBytes(sample, key)
			if hasMarkerWord(decodedSample) {
				full := data
				if len(full) > 1<<20 {
					full = full[:1<<20]
				}
				add("decoded:xor", xorBytes(full, key))
				break
			}
		}
	}
	return out
}

func xorBytes(data []byte, key byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ key
	}
	return out
}

var markerWords = [][]byte{
	[]byte("http"), []byte("curl"), []byte("bash"), []byte("stratum"),
	[]byte("powershell"), []byte("/dev/tcp"), []byte("socket"), []byte("exec"),
}

func hasMarkerWord(data []byte) bool {
	lower := bytes.ToLower(data)
	for _, w := range markerWords {
		if bytes.Contains(lower, w) {
			return true
		}
	}
	return false
}

func mostlyPrintable(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	printable := 0
	for _, b := range data {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b <= 0x7e) {
			printable++
		}
	}
	return float64(printable)/float64(len(data)) >= 0.85
}
