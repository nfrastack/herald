// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/stats"
)

// bridge between config and stats
func statsSettings(cfg *config.ConfigFile) stats.Settings {
	var s stats.Settings
	if cfg == nil {
		return s
	}
	if cfg.Stats != nil {
		s.ServerURL = cfg.Stats.ServerURL
		s.StatsFrequency = cfg.Stats.Frequency
		s.StatsEnabled = cfg.Stats.Enabled
	}
	if cfg.CheckNewVersion != nil {
		s.CheckFrequency = cfg.CheckNewVersion.Frequency
		s.CheckEnabled = cfg.CheckNewVersion.Enabled
	}
	return s
}

func buildReport(cfg *config.ConfigFile) stats.Report {
	var r stats.Report
	if cfg == nil {
		return r
	}
	r.Inputs = make(map[string]string, len(cfg.Inputs))
	for name, in := range cfg.Inputs {
		r.Inputs[name] = in.Type
	}
	r.Outputs = make(map[string]map[string]string, len(cfg.Outputs))
	for name, v := range cfg.Outputs {
		m, ok := v.(map[string]any)
		if !ok {
			r.Outputs[name] = map[string]string{}
			continue
		}
		out := map[string]string{}
		if s, ok := m["type"].(string); ok {
			out["type"] = s
		}
		if s, ok := m["provider"].(string); ok {
			out["provider"] = s
		}
		if s, ok := m["format"].(string); ok {
			out["format"] = s
		}
		r.Outputs[name] = out
	}
	r.Domains = make([]string, 0, len(cfg.Domains))
	for _, d := range cfg.Domains {
		r.Domains = append(r.Domains, d.Name)
	}
	r.DryRun = cfg.General.DryRun
	r.AllowMissing = cfg.General.AllowMissingOutputs
	r.SkipValidation = cfg.General.SkipDomainValidation
	if cfg.API != nil && cfg.API.Enabled {
		r.API = true
		r.APITLS = cfg.API.TLS != nil
	}
	return r
}

func statsOptions(cfg *config.ConfigFile) stats.Options {
	level, format, typ := "info", "", "console"
	if cfg != nil {
		level, format, typ = cfg.General.LogLevel, cfg.General.LogFormat, cfg.General.LogType
	}
	return stats.Options{
		Version:      Version,
		ImageVersion: stats.ImageVersion(),
		LicenseID:    installedLicenseID(),
		Channel:      buildChannel,
		GitCommit:    displayCommit(),
		Runtime:      stats.RuntimeInfo{Container: *containerFlag, Systemd: IsRunningUnderSystemd()},
		Log:          stats.LogOptions{Level: level, Format: format, Type: typ},
	}
}
