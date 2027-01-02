package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// errAccessEndShape is returned for an ends_at value that is not a JSON
// string at all (a number, a boolean, null).
var errAccessEndShape = fmt.Errorf(
	`ends_at must be a date and time with a time zone in RFC 3339 form, for example "2027-01-01T00:00:00Z"`,
)

// AccessEnd is the optional end of access for a host entry or a caller key.
//
// The zero value means no end is configured.  In a config file the value is
// a JSON string in RFC 3339 form, which requires a time zone: a string
// without one, an empty string, or any other value that cannot be read is an
// error when the settings are loaded.  A present value never means "no end".
type AccessEnd struct {
	at time.Time
}

// IsZero reports whether no end is configured.
func (e AccessEnd) IsZero() bool {
	return e.at.IsZero()
}

// At returns the end instant.  It is the zero time when no end is configured.
func (e AccessEnd) At() time.Time {
	return e.at
}

// UnmarshalJSON reads a configured end and refuses any value that is not a
// date and time with a time zone.
func (e *AccessEnd) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return errAccessEndShape
	}
	at, err := parseAccessEnd(raw)
	if err != nil {
		return err
	}
	e.at = at
	return nil
}

// MarshalJSON writes the configured end as an RFC 3339 string in UTC.
func (e AccessEnd) MarshalJSON() ([]byte, error) {
	return json.Marshal(e.at.UTC().Format(time.RFC3339))
}

// parseAccessEnd reads one configured end.  The time zone is required, so a
// date and time without one is refused instead of being read as UTC.
func parseAccessEnd(raw string) (time.Time, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return time.Time{}, fmt.Errorf(
			`ends_at is empty; a date and time with a time zone is required, for example "2027-01-01T00:00:00Z"`,
		)
	}
	at, err := time.Parse(time.RFC3339, value)
	if err == nil {
		return at, nil
	}
	if _, layoutErr := time.Parse("2006-01-02T15:04:05", value); layoutErr == nil {
		return time.Time{}, fmt.Errorf(
			`ends_at %q has no time zone; add one, for example %q`,
			value, value+"Z",
		)
	}
	return time.Time{}, fmt.Errorf(
		`ends_at %q is not a date and time with a time zone in RFC 3339 form, for example "2027-01-01T00:00:00Z"`,
		value,
	)
}

// APIKey is one bearer token of a host config, with an optional end.  In a
// config file a key is written either as a plain string or as an object with
// "key" and an optional "ends_at".  The key value is never written to a log
// or an error text.
type APIKey struct {
	// Key is the bearer token value.
	Key string
	// End is the optional end of this key.  Its zero value means no end.
	End time.Time
}

// UnmarshalJSON reads a plain token string as well as an object with "key"
// and an optional "ends_at".  Unknown object fields and a missing "key" are
// refused, so a misspelled setting cannot silently mean "no end".
func (k *APIKey) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var token string
		if err := json.Unmarshal(trimmed, &token); err != nil {
			return errors.New("api_keys entry is not a string")
		}
		*k = APIKey{Key: token}
		return nil
	}

	var entry struct {
		Key    string    `json:"key"`
		EndsAt AccessEnd `json:"ends_at"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entry); err != nil {
		return fmt.Errorf(`api_keys entry must be a token string or an object {"key": "...", "ends_at": "..."}: %w`, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("api_keys entry has unexpected trailing content")
	}
	if strings.TrimSpace(entry.Key) == "" {
		return errors.New(`api_keys entry object is missing "key"`)
	}
	*k = APIKey{Key: entry.Key, End: entry.EndsAt.At()}
	return nil
}

// MarshalJSON writes a key without an end as a plain string and a key with an
// end as an object, so a config written back without an end keeps the shape
// existing installations use.
func (k APIKey) MarshalJSON() ([]byte, error) {
	if k.End.IsZero() {
		return json.Marshal(k.Key)
	}
	return json.Marshal(struct {
		Key    string    `json:"key"`
		EndsAt AccessEnd `json:"ends_at"`
	}{Key: k.Key, EndsAt: AccessEnd{at: k.End}})
}
