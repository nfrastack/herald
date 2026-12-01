// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build community

package main

import (
	"github.com/nfrastack/herald/internal/config"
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
