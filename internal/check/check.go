// Package check implements the read-only aegis-ssh-mcp check command.  It
// validates host settings and rule profiles, probes each configured host's
// host name, SSH port, pinned host key and credential without running a
// command, and reports rule profiles that allow more than they probably
// should.
package check

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/rules"
)

// defaultConcurrency is how many hosts are checked at the same time.
const defaultConcurrency = 4

// Options configures one check run.
type Options struct {
	ConfigsDir  string
	RulesDir    string
	HostAlias   string
	Concurrency int
	Logger      *audit.Logger
}

// Line is one named check line for a host.
type Line struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// HostReport is the check result for one configured host or dynamic target.
type HostReport struct {
	Alias   string `json:"alias"`
	Host    string `json:"host,omitempty"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Profile string `json:"profile"`
	OK      bool   `json:"ok"`
	Checks  []Line `json:"checks"`
}

// ProfileReport is the loose-rule report for one rule profile in use.
type ProfileReport struct {
	Name     string            `json:"name"`
	File     string            `json:"file,omitempty"`
	Valid    bool              `json:"valid"`
	Error    string            `json:"error,omitempty"`
	Findings []rules.LooseRule `json:"findings,omitempty"`
}

// Report is the complete result of one check run.
type Report struct {
	OK           bool            `json:"ok"`
	Hosts        []HostReport    `json:"hosts"`
	RuleProfiles []ProfileReport `json:"rule_profiles"`
}

// HostEntry is one host config file load result.
type HostEntry struct {
	File  string
	Alias string
	Cfg   *config.HostConfig
	Err   error
}

// Run performs the check and returns its report.  A returned error means the
// check could not run at all (for example a missing directory or an unknown
// --host alias), which maps to exit code 2; problems found inside the check
// are reported in the report.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency
	}
	inspected, err := rules.InspectDir(opts.RulesDir)
	if err != nil {
		return nil, fmt.Errorf("read rules directory %s: %w", opts.RulesDir, err)
	}
	entries, err := loadHostEntries(opts.ConfigsDir)
	if err != nil {
		return nil, fmt.Errorf("read configs directory %s: %w", opts.ConfigsDir, err)
	}
	entries, err = filterHostEntries(entries, opts.HostAlias)
	if err != nil {
		return nil, err
	}
	profiles := indexProfiles(inspected)
	tasks := buildTasks(entries)
	report := &Report{
		Hosts:        runTasks(ctx, tasks, profiles, opts),
		RuleProfiles: buildProfileReports(entries, profiles, inspected),
	}
	report.OK = reportIsOK(report)
	return report, nil
}

// ExitCode maps a report to the command exit status: 0 fine, 1 something to
// look at.
func ExitCode(report *Report) int {
	if report.OK {
		return 0
	}
	return 1
}

func reportIsOK(report *Report) bool {
	for _, host := range report.Hosts {
		if !host.OK {
			return false
		}
	}
	for _, profile := range report.RuleProfiles {
		if !profile.Valid || len(profile.Findings) > 0 {
			return false
		}
	}
	return true
}

// loadHostEntries reads every .json host config file individually so one
// broken file does not hide the state of the others.  Results are in file
// name order.
func loadHostEntries(dir string) ([]HostEntry, error) {
	items, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(items))
	for _, item := range items {
		if item.IsDir() || filepath.Ext(item.Name()) != ".json" {
			continue
		}
		names = append(names, item.Name())
	}
	sort.Strings(names)

	entries := make([]HostEntry, 0, len(names))
	seen := make(map[string]string, len(names))
	for _, name := range names {
		path := filepath.Join(dir, name)
		cfg, loadErr := config.LoadHostConfig(path)
		if loadErr != nil {
			entries = append(entries, HostEntry{File: name, Alias: baseAlias(name), Err: loadErr})
			continue
		}
		if previous, exists := seen[cfg.Alias]; exists {
			entries = append(entries, HostEntry{
				File:  name,
				Alias: cfg.Alias,
				Err:   fmt.Errorf("duplicate host alias %q (already defined in %s)", cfg.Alias, previous),
			})
			continue
		}
		seen[cfg.Alias] = name
		entries = append(entries, HostEntry{File: name, Alias: cfg.Alias, Cfg: cfg})
	}
	return entries, nil
}

func baseAlias(fileName string) string {
	return fileName[:len(fileName)-len(filepath.Ext(fileName))]
}

// filterHostEntries keeps only the config matching alias.  Matching accepts
// the configured alias or the config file name without its extension, so a
// broken config can still be selected.
func filterHostEntries(entries []HostEntry, alias string) ([]HostEntry, error) {
	if alias == "" {
		return entries, nil
	}
	filtered := make([]HostEntry, 0, 1)
	for _, entry := range entries {
		if entry.Cfg != nil && entry.Cfg.Alias == alias {
			filtered = append(filtered, entry)
			continue
		}
		if entry.Cfg == nil && (entry.Alias == alias || baseAlias(entry.File) == alias) {
			filtered = append(filtered, entry)
		}
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("no host config matches %q", alias)
	}
	return filtered, nil
}

type checkTask struct {
	entry   HostEntry
	cfg     *config.HostConfig
	target  string
	timeout time.Duration
}

func buildTasks(entries []HostEntry) []checkTask {
	tasks := make([]checkTask, 0, len(entries))
	for _, entry := range entries {
		if entry.Cfg == nil {
			tasks = append(tasks, checkTask{entry: entry})
			continue
		}
		cfg := entry.Cfg
		timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = time.Duration(config.DefaultTimeoutSeconds) * time.Second
		}
		if cfg.ConfigType == config.ConfigTypeDynamic {
			targets := make([]string, 0, len(cfg.PinnedHosts))
			for host := range cfg.PinnedHosts {
				targets = append(targets, host)
			}
			sort.Strings(targets)
			for _, target := range targets {
				tasks = append(tasks, checkTask{entry: entry, cfg: cfg, target: target, timeout: timeout})
			}
			continue
		}
		tasks = append(tasks, checkTask{entry: entry, cfg: cfg, target: cfg.HostIP, timeout: timeout})
	}
	return tasks
}

func runTasks(ctx context.Context, tasks []checkTask, profiles *profileIndex, opts Options) []HostReport {
	reports := make([]HostReport, len(tasks))
	workers := opts.Concurrency
	if workers > len(tasks) {
		workers = len(tasks)
	}
	if workers <= 0 {
		return reports
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				reports[i] = checkTaskRun(ctx, tasks[i], profiles, opts.Logger)
			}
		}()
	}
	for i := range tasks {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return reports
}
