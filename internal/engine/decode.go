package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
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
	// Numeric character-code arrays: [99, 117, 114, 108] or 0x63,0x75,...
	reNumArray = regexp.MustCompile(`(?:0x[0-9a-fA-F]{1,2}|\d{1,3})(?:\s*,\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})){7,}`)
	reToken    = regexp.MustCompile(`[A-Za-z0-9+/=_.\-]{10,}`)
)

// decodeCandidates extracts plausible payloads embedded in data: long
// base64 tokens, long hex blobs, and single-byte-XOR text gated on a
// suspicious-context keyword. Everything is bounded (count + size).
func decodeCandidates(data []byte) []decodeCandidate {
	var out []decodeCandidate
	seen := map[[32]byte]struct{}{}
	add := func(kind string, b []byte) {
		if len(b) < 8 || len(b) > 1<<20 {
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

	// Single-byte XOR and Caesar/ROT13, gated on suspicious-context words:
	// sample a prefix and look for marker words in any shifted decoding.
	sample := data
	if len(sample) > 64<<10 {
		sample = sample[:64<<10]
	}
	lower := strings.ToLower(string(sample))
	gated := false
	for _, w := range []string{"xor", "decode", "payload", "obfusc", "shellcode", "rot13", "caesar", "cipher"} {
		if strings.Contains(lower, w) {
			gated = true
			break
		}
	}
	if gated {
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
		// ROT13 first (shift 13 gets its own label), then other shifts.
		for _, shift := range append([]int{13}, func() []int {
			var s []int
			for i := 1; i < 26; i++ {
				if i != 13 {
					s = append(s, i)
				}
			}
			return s
		}()...) {
			if hasMarkerWord(caesarBytes(sample, shift)) {
				full := data
				if len(full) > 1<<20 {
					full = full[:1<<20]
				}
				kind := "decoded:caesar"
				if shift == 13 {
					kind = "decoded:rot13"
				}
				add(kind, caesarBytes(full, shift))
				break
			}
		}
	}

	// Numeric character-code arrays decoded back to text.
	for _, tok := range reNumArray.FindAll(data, 16) {
		if len(out) >= 16 {
			break
		}
		parts := strings.Split(string(tok), ",")
		buf := make([]byte, 0, len(parts))
		valid := true
		for _, part := range parts {
			part = strings.TrimSpace(part)
			var v int64
			var err error
			if strings.HasPrefix(strings.ToLower(part), "0x") {
				v, err = strconv.ParseInt(part[2:], 16, 64)
			} else {
				v, err = strconv.ParseInt(part, 10, 64)
			}
			if err != nil || v < 0 || v > 255 {
				valid = false
				break
			}
			buf = append(buf, byte(v))
		}
		if valid && mostlyPrintable(buf) {
			add("decoded:charcodes", buf)
		}
	}

	// Reversed tokens (e.g. "hsab" tricks): if reversing a long token
	// reveals a marker word, scan the reversed form.
	for _, tok := range reToken.FindAll(data, 32) {
		if len(out) >= 20 {
			break
		}
		rev := reversedBytes(tok)
		if hasMarkerWord(rev) {
			add("decoded:reversed", rev)
		}
	}
	return out
}

func caesarBytes(data []byte, shift int) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		switch {
		case b >= 'a' && b <= 'z':
			out[i] = 'a' + byte((int(b-'a')-shift+26)%26)
		case b >= 'A' && b <= 'Z':
			out[i] = 'A' + byte((int(b-'A')-shift+26)%26)
		default:
			out[i] = b
		}
	}
	return out
}

func reversedBytes(data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[len(data)-1-i] = b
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
