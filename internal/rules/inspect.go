package rules

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ProfileFile is the load result for one .json rule file.  Err is set when
// that file failed the same strict load and validation an Engine applies.
type ProfileFile struct {
	Name    string
	Profile *Profile
	Err     error
}

// InspectDir loads every .json rule file in dir through the same loader an
// Engine uses, without stopping at the first invalid file.  Results are in
// file-name order.  A missing or unreadable directory returns an error; a
// broken individual file is reported in its ProfileFile.Err so the rest of
// the directory can still be checked.
func InspectDir(dir string) ([]ProfileFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)

	seen := make(map[string]string, len(names))
	results := make([]ProfileFile, 0, len(names))
	for _, name := range names {
		path := filepath.Join(dir, name)
		profile, err := loadProfile(path)
		if err != nil {
			results = append(results, ProfileFile{Name: name, Err: err})
			continue
		}
		if previous, exists := seen[profile.ProfileName]; exists {
			results = append(results, ProfileFile{
				Name: name,
				Err:  duplicateProfileError(profile.ProfileName, previous),
			})
			continue
		}
		seen[profile.ProfileName] = name
		results = append(results, ProfileFile{Name: name, Profile: profile})
	}
	return results, nil
}

// LooseRules returns the loose-rule findings for the named profile in the
// engine, or nil when the profile is not loaded.
func (e *Engine) LooseRules(profileName string) []LooseRule {
	e.mu.RLock()
	profile, ok := e.profiles[profileName]
	e.mu.RUnlock()
	if !ok {
		return nil
	}
	return profile.LooseRules()
}

// AllLooseRules returns the loose-rule findings for every loaded profile,
// ordered by profile name.
func (e *Engine) AllLooseRules() []LooseRule {
	names := e.ProfileNames()
	var out []LooseRule
	for _, name := range names {
		out = append(out, e.LooseRules(name)...)
	}
	return out
}

func duplicateProfileError(name, previous string) error {
	return &duplicateProfileErrorType{name: name, previous: previous}
}

type duplicateProfileErrorType struct {
	name     string
	previous string
}

func (e *duplicateProfileErrorType) Error() string {
	return "duplicate rule profile " + e.name + " (already defined in " + e.previous + ")"
}
