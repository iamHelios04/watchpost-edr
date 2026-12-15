package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

// ParseLine checks the wire bounds and JSON ambiguities before decoding known fields.
// Unknown additive fields consume the same byte, depth and key budgets.
func ParseLine(line []byte) (Event, error) {
	var e Event
	if len(line) < 3 || len(line) > MaxLine || line[len(line)-1] != '\n' ||
		bytes.ContainsAny(line[:len(line)-1], "\r\n") || !utf8.Valid(line) {
		return e, errors.New("invalid event framing")
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return e, errors.New("expected one JSON object")
	}
	if err := object(decoder, line, 1); err != nil {
		return e, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return e, errors.New("trailing JSON input")
	}
	if err := json.Unmarshal(line, &e); err != nil {
		return Event{}, err
	}
	if err := e.Validate(); err != nil {
		return Event{}, err
	}
	return e, nil
}

func object(decoder *json.Decoder, line []byte, depth int) error {
	if depth > 8 {
		return errors.New("JSON depth limit")
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok || !validKey(key) {
			return errors.New("invalid JSON key")
		}
		// Token returns the decoded key, so escaped aliases count as duplicates.
		if _, exists := seen[key]; exists || len(seen) == 64 {
			return errors.New("duplicate JSON key or key limit")
		}
		seen[key] = struct{}{}
		start := decoder.InputOffset()
		value, err := decoder.Token()
		if err != nil {
			return err
		}
		switch v := value.(type) {
		case json.Delim:
			if v != json.Delim('{') {
				return errors.New("invalid JSON container")
			}
			if err := object(decoder, line, depth+1); err != nil {
				return err
			}
		case string:
			if !Text(v, 256) || !validSurrogates(line[start:decoder.InputOffset()]) {
				return errors.New("invalid JSON string")
			}
		case json.Number:
			if _, err := strconv.ParseUint(v.String(), 10, 64); err != nil {
				return errors.New("invalid JSON integer")
			}
		case bool:
			// Additive fields may be boolean.
		default:
			return errors.New("invalid JSON value")
		}
	}
	if t, err := decoder.Token(); err != nil || t != json.Delim('}') {
		return errors.New("incomplete JSON object")
	}
	return nil
}

func validKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for _, c := range key {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// encoding/json accepts unmatched escaped UTF-16 surrogates as replacement
// characters. Preserve literal replacement characters and reject malformed escapes.
func validSurrogates(encoded []byte) bool {
	for i := 0; i+1 < len(encoded); i++ {
		if encoded[i] != '\\' {
			continue
		}
		i++
		if encoded[i] != 'u' || i+4 >= len(encoded) {
			continue
		}
		r, _ := strconv.ParseUint(string(encoded[i+1:i+5]), 16, 16)
		i += 4
		if r < 0xd800 || r > 0xdfff {
			continue
		}
		if r >= 0xdc00 || i+6 >= len(encoded) || encoded[i+1] != '\\' || encoded[i+2] != 'u' {
			return false
		}
		next, _ := strconv.ParseUint(string(encoded[i+3:i+7]), 16, 16)
		if next < 0xdc00 || next > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}
