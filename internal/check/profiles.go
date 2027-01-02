package check

import (
	"fmt"
	"sort"
	"strings"

	"aegis-ssh-mcp/internal/rules"
)

// profileIndex holds the rule profiles that loaded cleanly, indexed by profile
// name, plus the file errors from files that did not load.  It is built once
// and read by concurrent host checks.
type profileIndex struct {
	loaded map[string]*rules.Profile
	files  map[string]string // profile name -> rule file name
	broken []string          // "file: error" lines in file name order
}

func indexProfiles(inspected []rules.ProfileFile) *profileIndex {
	index := &profileIndex{
		loaded: make(map[string]*rules.Profile),
		files:  make(map[string]string),
	}
	for _, file := range inspected {
		if file.Err != nil {
			index.broken = append(index.broken, fmt.Sprintf("%s: %v", file.Name, file.Err))
			continue
		}
		index.loaded[file.Profile.ProfileName] = file.Profile
		index.files[file.Profile.ProfileName] = file.Name
	}
	return index
}

// profileCheck reports whether the host's rule profile was found and valid.
func profileCheck(name string, profiles *profileIndex) Line {
	fileName, ok := profiles.files[name]
	if ok {
		return Line{
			Name:    checkProfile,
			OK:      true,
			Message: fmt.Sprintf("rule profile %q found and valid (%s)", name, fileName),
		}
	}
	message := fmt.Sprintf(
		"rule profile %q was not found in the rules directory. Check rule_profile in the host config and add the rule file.",
		name,
	)
	if len(profiles.broken) > 0 {
		message = fmt.Sprintf(
			"rule profile %q was not found or did not load. Rule files with errors: %s. Fix the rule files or rule_profile and run the check again.",
			name, strings.Join(profiles.broken, "; "),
		)
	}
	return Line{Name: checkProfile, OK: false, Message: message}
}

// buildProfileReports reports every rule profile in use, plus any rule file
// that failed to load.
func buildProfileReports(entries []HostEntry, profiles *profileIndex, inspected []rules.ProfileFile) []ProfileReport {
	used := inUseProfiles(entries)
	reports := make([]ProfileReport, 0, len(used))
	for _, name := range used {
		profile, ok := profiles.loaded[name]
		if !ok {
			reports = append(reports, ProfileReport{
				Name:  name,
				Valid: false,
				Error: profileCheck(name, profiles).Message,
			})
			continue
		}
		reports = append(reports, ProfileReport{
			Name:     name,
			File:     profiles.files[name],
			Valid:    true,
			Findings: profile.LooseRules(),
		})
	}
	for _, file := range inspected {
		if file.Err == nil {
			continue
		}
		reports = append(reports, ProfileReport{
			Name:  file.Name,
			File:  file.Name,
			Valid: false,
			Error: file.Err.Error(),
		})
	}
	return reports
}

func inUseProfiles(entries []HostEntry) []string {
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.Cfg == nil {
			continue
		}
		seen[entry.Cfg.RuleProfile] = struct{}{}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
