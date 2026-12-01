// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package stats

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nfrastack/herald/internal/log"
)

var DefaultDumpRetention = 30 * 24 * time.Hour
var (
	dumpDir       string
	dumpRetention = DefaultDumpRetention
)

// Where inspectable report copies live.
func DumpDir() string {
	if dumpDir != "" {
		return dumpDir
	}
	return defaultDumpDir()
}

// write an inspectable copy of every usage payload as stats-YYYYMMDD-HHMMSS.nfrastat, one per report.
func DumpPayload(payload string, now time.Time) string {
	if payload == "" {
		return ""
	}
	if dumpRetention == 0 {
		return ""
	}
	dir := DumpDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.NewScopedLogger("usage-stats", "").With("error", err.Error()).Debug("payload dump failed")
		return ""
	}
	path := filepath.Join(dir, "stats-"+now.Format("20060102-150405")+".nfrastat")
	if err := os.WriteFile(path, []byte(payload+"\n"), 0o644); err != nil {
		log.NewScopedLogger("usage-stats", "").With("error", err.Error()).Debug("payload dump failed")
		return ""
	}
	cleanupOldDumps(dir)
	log.NewScopedLogger("usage-stats", "").With("file", path).Debug("payload written for inspection")
	return path
}

// default to <state dir>/stats.
func SetDumpDir(path string) {
	if path != "" {
		dumpDir = path
	}
}

// how long .nfrastat copies are kept. -1 keeps them forever.
func SetDumpRetention(d time.Duration) {
	dumpRetention = d
}

// drops expired stats-*.nfrastat dumps.
func cleanupOldDumps(dir string) {
	if dumpRetention <= 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-dumpRetention)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "stats-") || !strings.HasSuffix(name, ".nfrastat") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

func defaultDumpDir() string {
	return filepath.Join(fallbackStateDir(), "stats")
}

// alert when the path doesnt exist and we create it
func dumpDirDisplay() string {
	dir := DumpDir()
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		return dir
	}
	return fmt.Sprintf("%s (created on first usage stats report)", dir)
}
