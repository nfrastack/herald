// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: LicenseRef-NSLv1

// This file is part of the Supported (Supporter) edition of herald and is
// licensed under the Nfrastack Supporter License v1 (NSLv1).
// It is excluded from the Community build. !community.

//go:build !community

package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/log"
	"github.com/nfrastack/herald/internal/output"
)

var (
	mu          sync.Mutex
	configured  bool
	auditLogger = log.NewScopedLogger("[audit]", "")

	settings Settings
	dir      string
	bucket   string
	jsonFile *os.File
	textFile *os.File

	nowFunc = time.Now
)

type Entry struct {
	Time       string   `json:"time"`
	Actor      string   `json:"actor"`
	Action     string   `json:"action"`
	Domain     string   `json:"domain"`
	Hostname   string   `json:"hostname"`
	RecordType string   `json:"type"`
	Target     string   `json:"target,omitempty"`
	TTL        int      `json:"ttl,omitempty"`
	Outputs    []string `json:"outputs,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type Config struct {
	Enabled  *bool
	Format   string
	Path     string
	Filename string
	Rotation string
	Retain   string
	Mode     string
}

type Settings struct {
	Enabled  bool
	JSON     bool
	Text     bool
	Path     string
	Filename string
	Rotation string
	Retain   time.Duration
	Mode     os.FileMode
}

const (
	defaultFilename = "audit"
	defaultRotation = "daily"
	defaultRetain   = 90 * 24 * time.Hour
	defaultMode     = 0o600
)

func parseConfig(raw map[string]any) Config {
	var c Config
	if raw == nil {
		return c
	}
	if v, ok := raw["enabled"]; ok {
		c.Enabled = asBoolPtr(v)
	}
	c.Format = asString(raw["format"])
	c.Path = asString(raw["path"])
	c.Filename = asString(raw["filename"])
	c.Rotation = asString(raw["rotation"])
	c.Retain = asString(raw["retain"])
	c.Mode = asString(raw["mode"])
	return c
}

func asBoolPtr(v any) *bool {
	switch t := v.(type) {
	case bool:
		return &t
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		if s == "true" || s == "yes" || s == "1" {
			b := true
			return &b
		}
		if s == "false" || s == "no" || s == "0" {
			b := false
			return &b
		}
	}
	return nil
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (c Config) resolve() Settings {
	s := Settings{
		Enabled:  true,
		JSON:     true,
		Text:     true,
		Filename: defaultFilename,
		Rotation: defaultRotation,
		Retain:   defaultRetain,
		Mode:     defaultMode,
	}
	if c.Enabled != nil {
		s.Enabled = *c.Enabled
	}
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case "", "both":
	case "json":
		s.Text = false
	case "text":
		s.JSON = false
	default:
		// unknown: keep both, flagged by warnings
	}
	if c.Path != "" {
		s.Path = c.Path
	}
	if c.Filename != "" {
		s.Filename = c.Filename
	}
	switch strings.ToLower(strings.TrimSpace(c.Rotation)) {
	case "":
	case "never", "daily", "weekly", "monthly":
		s.Rotation = strings.ToLower(strings.TrimSpace(c.Rotation))
	default:
		// unknown: keep default, flagged by warnings
	}
	if c.Retain != "" {
		if d, err := parseRetain(c.Retain); err == nil {
			s.Retain = d
		}
	}
	if c.Mode != "" {
		if m, err := parseMode(c.Mode); err == nil {
			s.Mode = m
		}
	}
	return s
}

func (c Config) warnings() []string {
	var out []string
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case "", "both", "json", "text":
	default:
		out = append(out, fmt.Sprintf("unknown audit format %q, using both", c.Format))
	}
	switch strings.ToLower(strings.TrimSpace(c.Rotation)) {
	case "", "never", "daily", "weekly", "monthly":
	default:
		out = append(out, fmt.Sprintf("unknown audit rotation %q, using daily", c.Rotation))
	}
	if c.Retain != "" {
		if _, err := parseRetain(c.Retain); err != nil {
			out = append(out, fmt.Sprintf("unparsable audit retain %q, using 90d", c.Retain))
		}
	}
	if c.Mode != "" {
		if _, err := parseMode(c.Mode); err != nil {
			out = append(out, fmt.Sprintf("unparsable audit mode %q, using 0600", c.Mode))
		}
	}
	return out
}

func parseRetain(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty retain")
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d < 0 {
			return 0, fmt.Errorf("negative retain %q", s)
		}
		return d, nil
	}
	lower := strings.ToLower(s)
	for _, suf := range []struct {
		suffix string
		mult   time.Duration
	}{{"d", 24 * time.Hour}, {"w", 7 * 24 * time.Hour}} {
		if n, ok := strings.CutSuffix(lower, suf.suffix); ok {
			v, err := strconv.Atoi(strings.TrimSpace(n))
			if err != nil || v < 0 {
				return 0, fmt.Errorf("invalid retain %q", s)
			}
			return time.Duration(v) * suf.mult, nil
		}
	}
	if v, err := strconv.Atoi(lower); err == nil && v >= 0 {
		return time.Duration(v) * 24 * time.Hour, nil
	}
	return 0, fmt.Errorf("invalid retain %q", s)
}

func parseMode(s string) (os.FileMode, error) {
	s = strings.TrimSpace(s)
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o777 {
		return 0, fmt.Errorf("invalid mode %q", s)
	}
	return os.FileMode(v), nil
}

func jsonName(base string) string { return base + ".log" }

func textName(base string) string { return base + ".txt" }

func rotatedName(base, ext, bucket string) string {
	return fmt.Sprintf("%s-%s.%s", base, bucket, ext)
}

func bucketFor(t time.Time, rotation string) string {
	switch strings.ToLower(strings.TrimSpace(rotation)) {
	case "never":
		return ""
	case "weekly":
		d := t.UTC()
		wd := int(d.Weekday())
		if wd == 0 {
			wd = 7
		}
		return d.AddDate(0, 0, -(wd - 1)).Format("2006-01-02")
	case "monthly":
		return t.UTC().Format("2006-01")
	default: // "" and "daily"
		return t.UTC().Format("2006-01-02")
	}
}

func prune(dir, base string, retain time.Duration, now time.Time) []error {
	if retain <= 0 {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []error{err}
	}
	var errs []error
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		stamp, _, ok := splitRotated(name, base)
		if !ok {
			continue
		}
		when, err := time.Parse("2006-01-02", stamp)
		if err != nil {
			when, err = time.Parse("2006-01", stamp)
			if err != nil {
				continue
			}
		}
		if now.Sub(when.UTC()) > retain {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

func splitRotated(name, base string) (stamp, ext string, ok bool) {
	prefix := base + "-"
	if !strings.HasPrefix(name, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(name, prefix)
	dot := strings.LastIndex(rest, ".")
	if dot < 0 {
		return "", "", false
	}
	return rest[:dot], rest[dot+1:], true
}

func Record(e Entry) {
	mu.Lock()
	defer mu.Unlock()
	if jsonFile == nil && textFile == nil {
		return
	}
	if e.Time == "" {
		e.Time = nowFunc().UTC().Format(time.RFC3339)
	}
	writeLocked(e)
}

func TextLine(e Entry) string {
	var sb strings.Builder
	sb.WriteString(e.Time)
	fmt.Fprintf(&sb, " action=%s", e.Action)
	fmt.Fprintf(&sb, " domain=%s", quoteVal(e.Domain))
	if e.Hostname != "" {
		fmt.Fprintf(&sb, " host=%s", quoteVal(e.Hostname))
	}
	if e.RecordType != "" {
		fmt.Fprintf(&sb, " type=%s", e.RecordType)
	}
	if e.Target != "" {
		fmt.Fprintf(&sb, " target=%s", quoteVal(e.Target))
	}
	if e.TTL != 0 {
		fmt.Fprintf(&sb, " ttl=%d", e.TTL)
	}
	if e.Actor != "" {
		fmt.Fprintf(&sb, " actor=%s", quoteVal(e.Actor))
	}
	if len(e.Outputs) > 0 {
		fmt.Fprintf(&sb, " outputs=%s", quoteVal(strings.Join(e.Outputs, ",")))
	}
	if e.Error != "" {
		fmt.Fprintf(&sb, " error=%s", strconv.Quote(e.Error))
	}
	return sb.String()
}

func quoteVal(s string) string {
	if strings.ContainsAny(s, " \t\"") {
		return strconv.Quote(s)
	}
	return s
}

func Setup(cfg *config.ConfigFile) {
	mu.Lock()
	defer mu.Unlock()
	if configured {
		return
	}
	if cfg == nil {
		return
	}
	acfg := parseConfig(cfg.Audit)
	for _, w := range acfg.warnings() {
		auditLogger.With("action", "audit.setup").Warn("%s", w)
	}
	settings = acfg.resolve()
	if !settings.Enabled {
		configured = true
		return
	}
	dir = settings.Path
	if dir == "" {
		dir = cfg.ResolveStateDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		auditLogger.With("action", "audit.setup").Warn("audit log disabled, state dir unavailable: %v", err)
		return
	}
	bucket = bucketFor(nowFunc(), settings.Rotation)
	if err := openLocked(); err != nil {
		auditLogger.With("action", "audit.setup").Warn("audit log disabled: %v", err)
		return
	}
	pruneLocked()
	output.MutationHook = func(m output.Mutation) {
		mu.Lock()
		defer mu.Unlock()
		if settings.Rotation != "never" {
			if b := bucketFor(nowFunc(), settings.Rotation); b != bucket {
				rotateLocked(b)
				if jsonFile == nil && textFile == nil {
					return
				}
			}
		}
		writeLocked(Entry{
			Time:       nowFunc().UTC().Format(time.RFC3339),
			Actor:      m.Source,
			Action:     m.Op,
			Domain:     m.Domain,
			Hostname:   m.Hostname,
			RecordType: m.RecordType,
			Target:     m.Target,
			TTL:        m.TTL,
			Outputs:    m.Profiles,
			Error:      m.Error,
		})
	}
	configured = true
	auditLogger.With("action", "audit.setup").Debug("audit log: dir=%s file=%s format json=%t text=%t rotation=%s",
		dir, settings.Filename, settings.JSON, settings.Text, settings.Rotation)
}

func openLocked() error {
	if settings.JSON {
		f, err := os.OpenFile(filepath.Join(dir, jsonName(settings.Filename)),
			os.O_APPEND|os.O_CREATE|os.O_WRONLY, settings.Mode)
		if err != nil {
			return err
		}
		jsonFile = f
	}
	if settings.Text {
		f, err := os.OpenFile(filepath.Join(dir, textName(settings.Filename)),
			os.O_APPEND|os.O_CREATE|os.O_WRONLY, settings.Mode)
		if err != nil {
			if jsonFile != nil {
				jsonFile.Close()
				jsonFile = nil
			}
			return err
		}
		textFile = f
	}
	return nil
}

func rotateLocked(newBucket string) {
	if jsonFile != nil {
		jsonFile.Close()
		jsonFile = nil
	}
	if textFile != nil {
		textFile.Close()
		textFile = nil
	}
	rename := func(live, ext string) {
		src := filepath.Join(dir, live)
		if _, err := os.Stat(src); err != nil {
			return
		}
		dst := filepath.Join(dir, rotatedName(settings.Filename, ext, bucket))
		if err := os.Rename(src, dst); err != nil {
			auditLogger.With("action", "audit.rotate").Warn("rotation rename failed: %v", err)
		}
	}
	if settings.JSON {
		rename(jsonName(settings.Filename), "log")
	}
	if settings.Text {
		rename(textName(settings.Filename), "txt")
	}
	bucket = newBucket
	if err := openLocked(); err != nil {
		auditLogger.With("action", "audit.rotate").Warn("rotation reopen failed: %v", err)
		return
	}
	pruneLocked()
}

func pruneLocked() {
	for _, err := range prune(dir, settings.Filename, settings.Retain, nowFunc()) {
		auditLogger.With("action", "audit.prune").Warn("prune failed: %v", err)
	}
}

func writeLocked(e Entry) {
	if settings.JSON && jsonFile != nil {
		line, err := json.Marshal(e)
		if err == nil {
			if _, err := jsonFile.Write(append(line, '\n')); err != nil {
				auditLogger.With("action", "audit.write").Warn("audit log write failed: %v", err)
			}
		}
	}
	if settings.Text && textFile != nil {
		if _, err := textFile.WriteString(TextLine(e) + "\n"); err != nil {
			auditLogger.With("action", "audit.write").Warn("audit text log write failed: %v", err)
		}
	}
}
