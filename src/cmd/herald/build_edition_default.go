// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !community

package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/license"
	auditsupport "github.com/nfrastack/herald/supported/audit"
	revlicense "github.com/nfrastack/herald/supported/license"
	outputroutesupport "github.com/nfrastack/herald/supported/outputroute"
	scopesupport "github.com/nfrastack/herald/supported/scope"
	verifysupport "github.com/nfrastack/herald/supported/verify"
)

const buildEdition = "supported"

func editionLabel() string {
	return "Supported (AGPL-3.0-or-later + NSLv1)"
}

func editionLine() string {
	if license.Community() {
		line := "edition: community | License: AGPL-3.0-or-later"
		if lic, err := license.Installed(); err == nil && lic != nil {
			if rl := revlicense.RevokedEditionLine(lic); rl != "" {
				line = rl
			}
		}
		return line
	}
	lic, err := license.Installed()
	if err != nil || lic == nil {
		return "edition: community | License: AGPL-3.0-or-later"
	}
	expires := lic.ExpiresAt
	if t, err := time.Parse(time.RFC3339, expires); err == nil {
		expires = t.Format("2006-01-02")
	}
	tier := strings.TrimSpace(lic.Tier)
	if tier != "" && tier != "supported" {
		return fmt.Sprintf("edition: supported · %s | expires %s", tier, expires)
	}
	return fmt.Sprintf("edition: supported | expires %s", expires)
}

func licenseLabel() string {
	if license.Community() {
		return "AGPL-3.0-or-later"
	}
	lic, err := license.Installed()
	if err != nil || lic == nil {
		return "AGPL-3.0-or-later"
	}
	label := "NSLv1"
	if t, ok := lic.ExpiryTime(); ok {
		label += fmt.Sprintf(" (expires %s)", t.Format("2006-01-02"))
	}
	return label
}

func runtimeMode() string {
	if license.Community() {
		return "community"
	}
	return "supporter"
}

func runtimeNote() string {
	lic, err := license.Installed()
	if err != nil || lic == nil {
		return "no license installed - running in community mode"
	}
	if note := revlicense.RevokedRuntimeNote(lic); note != "" {
		return note
	}
	if license.IsExpired(lic) {
		return "license expired - running in community mode"
	}
	return ""
}

func installedLicenseID() string { return revlicense.InstalledID() }

func reportLicenseVerdict(revoked bool) {
	revlicense.NoteServerVerdict(revlicense.InstalledID(), revoked)
}

func maybePrintLicenseWarning(warn bool) {
	if warn {
		revlicense.PrintRevocationWarning()
	}
}

func startEditionBackgroundServices() {
	license.IsRevoked = revlicense.IsRevokedCached
}

func setupLicenseWatch(cfg *config.ConfigFile) {
	revlicense.SetupLicenseWatch(cfg)
}

func setupScopeEnforcement(cfg *config.ConfigFile) {
	scopesupport.Setup(cfg)
}

func setupOutputRouting() {
	outputroutesupport.Install()
}

func setupAuditLog(cfg *config.ConfigFile) {
	auditsupport.Setup(cfg)
}

func setupVerify(cfg *config.ConfigFile) {
	verifysupport.Setup(cfg)
}
