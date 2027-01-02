package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"aegis-ssh-mcp/internal/strictjson"
)

// lintSidecarSuffix names the optional file paired with a rule profile that
// records accepted loose-rule findings beside the profile.  The suffix does
// not end in .json, so the rule loader ignores it as a rule file and older
// releases that do not know the sidecar still load the profile itself.
const lintSidecarSuffix = ".lint-exceptions"

type lintSidecarFile struct {
	ProfileName    string          `json:"profile_name"`
	LintExceptions []LintException `json:"lint_exceptions"`
}

// loadLintSidecar reads the optional sidecar beside profilePath and appends
// its recorded exceptions to the profile.  A missing sidecar is not an error.
func loadLintSidecar(profilePath string, p *Profile) error {
	sidecarPath := strings.TrimSuffix(profilePath, ".json") + lintSidecarSuffix
	//nolint:gosec // G304: the path comes from the operator-configured rules directory, not a request
	data, err := os.ReadFile(sidecarPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", sidecarPath, err)
	}
	file, err := decodeLintSidecar(data)
	if err != nil {
		return fmt.Errorf("parsing %s: %w", sidecarPath, err)
	}
	if file.ProfileName != p.ProfileName {
		return fmt.Errorf(
			"parsing %s: profile_name %q does not match profile %q",
			sidecarPath,
			file.ProfileName,
			p.ProfileName,
		)
	}
	p.LintExceptions = append(p.LintExceptions, file.LintExceptions...)
	return nil
}

func decodeLintSidecar(data []byte) (lintSidecarFile, error) {
	if err := strictjson.RejectDuplicateKeys(data); err != nil {
		return lintSidecarFile{}, err
	}
	var file lintSidecarFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return lintSidecarFile{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return lintSidecarFile{}, fmt.Errorf("unexpected trailing content")
	}
	if strings.TrimSpace(file.ProfileName) == "" {
		return lintSidecarFile{}, fmt.Errorf("missing required field: profile_name")
	}
	return file, nil
}
