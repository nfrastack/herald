// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package stats

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nfrastack/herald/internal/log"
)

// first run after fresh install delay wait for logs to appear
const initialReportDelay = 5 * time.Minute

const docsURL = "https://nfrastack.com/herald"

type Settings struct {
	ServerURL      string // nfra api -  "" = built-in default
	StatsFrequency string // hourly|daily|weekly|monthly|never (default daily)
	StatsEnabled   bool
	CheckFrequency string // hourly|daily|weekly|monthly|never (default daily)
	CheckEnabled   *bool  // nil = default on
}

type Manager struct {
	settings  Settings
	stateDir  string
	key       string
	client    *Client
	start     time.Time
	container bool
	channel   string
}

// zero settings means defaults: stats OFF, version check ON daily.
// key is the x-nfrastack-key
func NewManager(s Settings, stateDir, key string) *Manager {
	if stateDir == "" {
		stateDir = fallbackStateDir()
	}
	m := &Manager{
		settings: s,
		stateDir: stateDir,
		key:      key,
		client:   NewClient(s.ServerURL, key),
		start:    time.Now(),
	}
	// all reports are stored in <state>/stats as .nfrastat (30d retention) so you can see what's going out.
	SetDumpDir(filepath.Join(stateDir, "stats"))
	SetDumpRetention(DefaultDumpRetention)
	return m
}

// off by default - on allows me to see what is worth spending development time on.
func (m *Manager) Enabled() bool {
	if m == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("HERALD_STATS_ENABLED"))) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	}
	return m.settings.StatsEnabled
}

// ON by default so that you know if theres new version to upgrade to
func (m *Manager) VersionCheckEnabled() bool {
	if m == nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("HERALD_CHECK_NEW_VERSION"))) {
	case "false", "0", "no":
		return false
	case "true", "1", "yes":
		return true
	}
	return m.settings.CheckEnabled == nil || *m.settings.CheckEnabled
}

func (m *Manager) EnsureInstanceID() string {
	if m == nil {
		return ""
	}
	return loadOrCreateInstanceID(m.stateDir)
}

func (m *Manager) SetContainer(inContainer bool) {
	if m != nil {
		m.container = inContainer
	}
}

func (m *Manager) SetChannel(channel string) {
	if m != nil {
		m.channel = strings.ToLower(strings.TrimSpace(channel))
	}
}

func (m *Manager) PreviousVersion() string {
	if m == nil {
		return ""
	}
	return previousVersion(m.stateDir)
}

// Startup must show at a glance what leaves the machine, how often,
// and where to inspect it.
func (m *Manager) LogStartup() {
	if m == nil {
		return
	}
	if !m.Enabled() {
		if m.container {
			log.NewScopedLogger("usage-stats", "").Info("usage stats collection is disabled. enable via HERALD_STATS_ENABLED=true. details: %s", docsURL)
		} else {
			log.NewScopedLogger("usage-stats", "").Info("usage stats collection is disabled. enable it via stats.enabled in the config. details: %s", docsURL)
		}
	} else {
		state := m.stateDir
		if state == "" {
			state = "ephemeral"
		}
		log.NewScopedLogger("usage-stats", "").With(
			"frequency", m.statsFrequency(),
			"last_report", lastActivity(lastReportAt(m.stateDir)),
			"payload_inspection", dumpDirDisplay(),
			"state", state,
		).Info("usage stats collection is enabled - thank you for helping improve herald by sharing anonymous usage data. details: " + docsURL)
	}

	if !m.VersionCheckEnabled() {
		log.NewScopedLogger("version-check", "").Info("version check is disabled - you will not be notified when a new version is available. re-enable it via check_new_version.enabled or HERALD_CHECK_NEW_VERSION=true.")
		return
	}
	log.NewScopedLogger("version-check", "").With(
		"frequency", m.versionCheckFrequency(),
		"last_check", lastActivity(lastCheckAt(m.stateDir)),
	).Info("version check enabled - you will be notified when a new version is available")
}

// command line initiated version check bypassing schedule
var errManagerUnavailable = errors.New("usage stats manager unavailable - cannot run a version check")

// nfrastack container detection
func ImageVersion() string {
	for _, env := range []string{"IMAGE_VERSION", "IMAGE_TAG"} {
		if v := os.Getenv(env); v != "" {
			return v
		}
	}
	return ""
}

func (m *Manager) CheckVersionNow(ctx context.Context, version string, opts Options) (*VersionResponse, error) {
	if m == nil || m.client == nil {
		return nil, errManagerUnavailable
	}
	payload := CheckPayload(ToolHerald, version, opts)
	return m.client.CheckVersion(ctx, payload)
}

func (m *Manager) BuildReport(version string, opts Options, r Report) (string, error) {
	b := NewReportBuilder(opts, m.EnsureInstanceID(), m.PreviousVersion(), time.Since(m.start))
	return b.Build(r)
}

func (m *Manager) MaybeStartBackground(version string, opts Options, buildReport func() (string, error)) {
	if m == nil {
		return
	}
	if m.VersionCheckEnabled() && version != "" && m.checkDue() {
		go func() {
			time.Sleep(initialReportDelay)
			ctx, cancel := context.WithTimeout(context.Background(), clientTimeout)
			defer cancel()
			resp, err := m.CheckVersionNow(ctx, version, opts)
			if err != nil {
				log.NewScopedLogger("version-check", "").With("error", DescribeError(err)).Debug("background version check failed")
				return
			}
			m.rememberCheck(version)
			m.announce(resp, version, opts)
		}()
	}
	if m.Enabled() && m.reportDue() {
		go func() {
			time.Sleep(initialReportDelay)
			payload, err := buildReport()
			if err != nil {
				log.NewScopedLogger("usage-stats", "").With("error", err.Error()).Debug("report build failed - no report sent")
				return
			}
			DumpPayload(payload, time.Now())
			ctx, cancel := context.WithTimeout(context.Background(), clientTimeout)
			defer cancel()
			if err := m.client.Report(ctx, payload); err != nil {
				log.NewScopedLogger("usage-stats", "").With("error", DescribeError(err)).Debug("usage report failed - will retry next window")
				return
			}
			rememberReportAt(m.stateDir, time.Now())
			log.NewScopedLogger("usage-stats", "").Debug("usage report sent")
		}()
	}
}

func (m *Manager) checkDue() bool {
	return m.due(lastCheckAt(m.stateDir), m.versionCheckFrequency())
}

func (m *Manager) reportDue() bool {
	return m.due(lastReportAt(m.stateDir), m.statsFrequency())
}

func (m *Manager) due(last, freq string) bool {
	if last == "" {
		return true
	}
	h := parseFrequency(freq)
	if h < 0 {
		return false
	}
	t, err := time.Parse(time.RFC3339, last)
	if err != nil {
		return true
	}
	return time.Since(t) >= time.Duration(h)*time.Hour
}

func (m *Manager) rememberCheck(version string) {
	rememberCheck(m.stateDir, version)
}

func (m *Manager) statsFrequency() string {
	if m != nil && m.settings.StatsFrequency != "" {
		return m.settings.StatsFrequency
	}
	return "daily"
}

func (m *Manager) versionCheckFrequency() string {
	if m != nil && m.settings.CheckFrequency != "" {
		return m.settings.CheckFrequency
	}
	return "daily"
}

// log Logs when a newer release exists
func (m *Manager) announce(resp *VersionResponse, current string, opts Options) {
	if resp == nil {
		return
	}
	if resp.LicenseRevoked {
		log.NewScopedLogger("version-check", "").Warn("server reports this license has been revoked - supporter features are disabled")
	}
	if IsNewer(current, resp.Latest) {
		extra := ""
		if resp.Critical {
			extra = " (CRITICAL - upgrade strongly recommended)"
		}
		log.NewScopedLogger("version-check", "").With("latest", resp.Latest, "released", resp.DateReleased).Info("new version available%s", extra)
		if resp.DownloadURL != "" {
			log.NewScopedLogger("version-check", "").With("download", resp.DownloadURL).Info("download")
		}
	}
	for _, n := range resp.Notices {
		if n.Text == "" {
			continue
		}
		sev := n.Severity
		if sev == "" {
			sev = "info"
		}
		log.NewScopedLogger("version-check", "").With("severity", sev).Info("%s", n.Text)
	}
}

// map plain english to numerical values
func parseFrequency(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "daily":
		return 24
	case "hourly":
		return 1
	case "weekly":
		return 24 * 7
	case "monthly":
		return 24 * 30
	case "never", "off", "disabled":
		return -1
	default:
		return 24
	}
}

func lastActivity(last string) string {
	if last == "" {
		return "never"
	}
	return last
}
