// Package strictjson checks JSON documents read from configuration files
// before they are decoded.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// frame tracks one open JSON container while duplicate keys are scanned.
type frame struct {
	object    bool
	expectKey bool
	keys      map[string]struct{}
}

// RejectDuplicateKeys reports an error when an object in data repeats a key
// at the same nesting level. Keys are compared the way encoding/json matches
// struct field names, so keys that differ only in letter case count as the
// same key. Nested objects and objects inside arrays are checked as well.
func RejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	stack := make([]frame, 0, 8)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if len(stack) > 0 {
				return fmt.Errorf("invalid JSON: unexpected end of input")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid JSON: %w", err)
		}
		stack, err = applyToken(stack, tok)
		if err != nil {
			return err
		}
	}
}

func applyToken(stack []frame, tok json.Token) ([]frame, error) {
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return stack, recordScalar(stack, tok)
	}
	return applyDelimiter(stack, delim)
}

func applyDelimiter(stack []frame, delim json.Delim) ([]frame, error) {
	switch delim {
	case '{':
		return append(stack, frame{object: true, expectKey: true, keys: map[string]struct{}{}}), nil
	case '[':
		return append(stack, frame{}), nil
	case '}', ']':
		if len(stack) == 0 {
			return stack, fmt.Errorf("unexpected closing delimiter %q", delim)
		}
		stack = stack[:len(stack)-1]
		markValueDone(stack)
		return stack, nil
	default:
		return stack, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func recordScalar(stack []frame, tok json.Token) error {
	if len(stack) == 0 {
		return nil
	}
	top := &stack[len(stack)-1]
	if !top.object {
		return nil
	}
	if !top.expectKey {
		top.expectKey = true
		return nil
	}
	key, ok := tok.(string)
	if !ok {
		return fmt.Errorf("object key is not a string")
	}
	folded := foldKey(key)
	if _, exists := top.keys[folded]; exists {
		return fmt.Errorf("duplicate object key %q", key)
	}
	top.keys[folded] = struct{}{}
	top.expectKey = false
	return nil
}

func markValueDone(stack []frame) {
	if len(stack) > 0 && stack[len(stack)-1].object {
		stack[len(stack)-1].expectKey = true
	}
}

// foldKey returns a canonical form such that two keys share a form exactly
// when bytes.EqualFold reports them equal, matching how encoding/json resolves
// field names.
func foldKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); {
		if c := key[i]; c < utf8.RuneSelf {
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			b.WriteByte(c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(key[i:])
		b.WriteRune(foldRune(r))
		i += size
	}
	return b.String()
}

// foldRune returns the smallest rune in r's simple fold set.
func foldRune(r rune) rune {
	for {
		next := unicode.SimpleFold(r)
		if next <= r {
			return next
		}
		r = next
	}
}
