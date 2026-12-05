// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build community

package main

import (
	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/log"
)

const buildEdition = "community"

func editionLabel() string {
	return "Community (AGPL-3.0-or-later)"
}

func editionLine() string {
	return "edition: community | License: AGPL-3.0-or-later"
}

func licenseLabel() string {
	return "AGPL-3.0-or-later"
}

func runtimeMode() string {
	return "community"
}

func runtimeNote() string {
	return ""
}

func installedLicenseID() string { return "" }

func reportLicenseVerdict(_ bool) {}

func maybePrintLicenseWarning(_ bool) {}

func startEditionBackgroundServices() {}

func setupLicenseWatch(_ *config.ConfigFile) {}

func setupAuditLog(_ *config.ConfigFile) {}

func setupVerify(cfg *config.ConfigFile) {
	if cfg == nil {
		return
	}
	for name, raw := range cfg.Outputs {
		profile, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		testRaw, ok := profile["test"]
		if !ok {
			continue
		}
		testMap, ok := testRaw.(map[string]any)
		if !ok {
			continue
		}
		if check, ok := testMap["check"]; ok {
			switch v := check.(type) {
			case bool:
				if v {
					log.NewScopedLogger("[input]", "").With("action", "config.verify", "profile", name).Warn("propagation checks require the Supported build, ignoring")
				}
			case string:
				if v == "true" || v == "yes" || v == "1" {
					log.NewScopedLogger("[input]", "").With("action", "config.verify", "profile", name).Warn("propagation checks require the Supported build, ignoring")
				}
			}
		}
	}
}

func setupOutputRouting() {}

func setupScopeEnforcement(cfg *config.ConfigFile) {
	if cfg == nil {
		return
	}
	for name, in := range cfg.Inputs {
		if _, ok := in.Options["allowed_domains"]; ok {
			log.NewScopedLogger("[input]", "").With("action", "config.scope", "provider", name).Warn("allowed_domains requires the Supported build, ignoring")
		}
	}
}
