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
	if err := object(decoder, line, 1, envelopeObject); err != nil {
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

type wireObject uint8

const (
	ordinaryObject wireObject = iota
	envelopeObject
	evidenceObject
	targetGroupsObject
)

func nestedWireObject(parent wireObject, key string) wireObject {
	switch {
	case parent == envelopeObject && key == "evidence":
		return evidenceObject
	case parent == evidenceObject && key == "target_groups":
		return targetGroupsObject
	default:
		return ordinaryObject
	}
}

func object(decoder *json.Decoder, line []byte, depth int, scope wireObject) error {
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
			switch {
			case v == json.Delim('{'):
				if err := object(decoder, line, depth+1, nestedWireObject(scope, key)); err != nil {
					return err
				}
			case v == json.Delim('[') && scope == targetGroupsObject && key == "initial_namespace_gid_prefix":
				if err := groupPrefix(decoder); err != nil {
					return err
				}
			default:
				return errors.New("invalid JSON container")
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

// groupPrefix is the only list in the wire profile. Check its bounds before
// allocating a typed slice during JSON unmarshal.
func groupPrefix(decoder *json.Decoder) error {
	for length := 0; decoder.More(); length++ {
		if length == maxGroupPrefix {
			return errors.New("group prefix exceeds element limit")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		n, ok := token.(json.Number)
		if !ok {
			return errors.New("group prefix entries must be integers")
		}
		if _, err := strconv.ParseUint(n.String(), 10, 32); err != nil {
			return errors.New("invalid group identifier")
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
		return errors.New("incomplete group prefix")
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
