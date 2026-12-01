// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package stats

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/nfrastack/herald/internal/log"
)

// persistent stats and version check state
// two json files located at:
//
//	<state>/stats.json   {instance_id, last_report_at}
//	<state>/version.json {last_check_at, previous_version, checks}
//
// instance_id is random hex string generated once per machine/state to track new/return

type statsFile struct {
	InstanceID   string `json:"instance_id"`
	LastReportAt string `json:"last_report_at,omitempty"`
}

type versionFile struct {
	LastCheckAt     string `json:"at,omitempty"`
	PreviousVersion string `json:"prev,omitempty"`
	Checks          int    `json:"c,omitempty"`
}

var stateMu sync.Mutex

func statsPath(stateDir string) string   { return filepath.Join(stateDir, "stats.json") }
func versionPath(stateDir string) string { return filepath.Join(stateDir, "version.json") }

func readJSON(path string, v any) bool {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return false
	}
	return json.Unmarshal(b, v) == nil
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func newInstanceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return time.Now().UTC().Format("20060102150405.000000000")
	}
	return hex.EncodeToString(b[:])
}

func loadOrCreateInstanceID(stateDir string) string {
	stateMu.Lock()
	defer stateMu.Unlock()
	var st statsFile
	if readJSON(statsPath(stateDir), &st) && st.InstanceID != "" {
		return st.InstanceID
	}
	st.InstanceID = newInstanceID()
	if err := writeJSON(statsPath(stateDir), &st); err != nil {
		log.NewScopedLogger("usage-stats", "").With("error", err.Error()).Debug("state unwritable - reporting ephemeral")
	}
	return st.InstanceID
}

func lastReportAt(stateDir string) string {
	var st statsFile
	if readJSON(statsPath(stateDir), &st) {
		return st.LastReportAt
	}
	return ""
}

func rememberReportAt(stateDir string, t time.Time) {
	stateMu.Lock()
	defer stateMu.Unlock()
	var st statsFile
	readJSON(statsPath(stateDir), &st)
	if st.InstanceID == "" {
		st.InstanceID = newInstanceID()
	}
	st.LastReportAt = t.UTC().Format(time.RFC3339)
	if err := writeJSON(statsPath(stateDir), &st); err != nil {
		log.NewScopedLogger("usage-stats", "").With("error", err.Error()).Debug("state unwritable")
	}
}

func lastCheckAt(stateDir string) string {
	var st versionFile
	if readJSON(versionPath(stateDir), &st) {
		return st.LastCheckAt
	}
	return ""
}

func rememberCheck(stateDir, version string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	var st versionFile
	readJSON(versionPath(stateDir), &st)
	st.LastCheckAt = time.Now().UTC().Format(time.RFC3339)
	st.Checks++
	if version != "" {
		st.PreviousVersion = version
	}
	if err := writeJSON(versionPath(stateDir), &st); err != nil {
		log.NewScopedLogger("version-check", "").With("error", err.Error()).Debug("state unwritable")
	}
}

func previousVersion(stateDir string) string {
	var st versionFile
	if readJSON(versionPath(stateDir), &st) {
		return st.PreviousVersion
	}
	return ""
}

func fallbackStateDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return filepath.Join(h, ".local", "state", "herald")
	}
	return filepath.Join(string(filepath.Separator), "var", "lib", "herald")
}
