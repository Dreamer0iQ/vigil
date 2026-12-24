package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// DecodeStrictLowerArgs parses raw JSON tool arguments strictly as a single JSON object,
// rejecting ANY non-lowercase key (including Unicode case-fold confusables) and ANY duplicate
// key under strings.EqualFold at every nesting level. It returns the decoded map along with
// strictly canonical re-marshaled lowercase JSON bytes.
func DecodeStrictLowerArgs(raw json.RawMessage) (map[string]any, json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return map[string]any{}, json.RawMessage("{}"), nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, fmt.Errorf("invalid JSON arguments: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, nil, fmt.Errorf("invalid JSON arguments: top-level value must be a JSON object")
	}

	obj, err := decodeStrictLowerObject(dec, 0)
	if err != nil {
		return nil, nil, err
	}

	// Reject any trailing tokens after the top-level object.
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, nil, fmt.Errorf("invalid trailing JSON arguments: %w", err)
		}
		return nil, nil, fmt.Errorf("invalid trailing JSON token %v", extra)
	}

	canonical, err := json.Marshal(obj)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal canonical JSON arguments: %w", err)
	}
	return obj, json.RawMessage(canonical), nil
}

const maxStrictJSONDepth = 32

func decodeStrictLowerObject(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > maxStrictJSONDepth {
		return nil, fmt.Errorf("JSON arguments exceed maximum nesting depth")
	}
	out := make(map[string]any)
	seenKeys := make([]string, 0, 8)

	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid JSON object: %w", err)
		}
		if d, ok := tok.(json.Delim); ok && d == '}' {
			return out, nil
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("expected string JSON key, got %T", tok)
		}
		if err := validateStrictLowerKey(key); err != nil {
			return nil, err
		}
		for _, prev := range seenKeys {
			if strings.EqualFold(prev, key) {
				return nil, fmt.Errorf("duplicate JSON key %q (conflicts with %q)", key, prev)
			}
		}
		seenKeys = append(seenKeys, key)

		val, err := decodeStrictLowerValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
}

func decodeStrictLowerArray(dec *json.Decoder, depth int) ([]any, error) {
	if depth > maxStrictJSONDepth {
		return nil, fmt.Errorf("JSON arguments exceed maximum nesting depth")
	}
	out := make([]any, 0)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid JSON array: %w", err)
		}
		if d, ok := tok.(json.Delim); ok && d == ']' {
			return out, nil
		}
		val, err := decodeStrictLowerFromToken(dec, tok, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
	}
}

func decodeStrictLowerValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON value: %w", err)
	}
	return decodeStrictLowerFromToken(dec, tok, depth)
}

func decodeStrictLowerFromToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			return decodeStrictLowerObject(dec, depth)
		case '[':
			return decodeStrictLowerArray(dec, depth)
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", d)
		}
	}
	return tok, nil
}

func validateStrictLowerKey(key string) error {
	if key == "" {
		return fmt.Errorf("empty JSON key is not allowed")
	}
	if strings.ToLower(key) != key {
		return fmt.Errorf("non-lowercase JSON key %q is not allowed", key)
	}
	// Reject non-ASCII case-fold confusables (e.g. U+017F long s 'ſ' folds to 's',
	// U+212A Kelvin 'K' folds to 'k') that encoding/json's EqualFold struct matcher accepts.
	for _, r := range key {
		if r > unicode.MaxASCII && unicode.SimpleFold(r) != r {
			return fmt.Errorf("non-ASCII case-folding JSON key %q is not allowed", key)
		}
	}
	return nil
}
