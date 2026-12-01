// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !community

package main

import (
	revlicense "github.com/nfrastack/herald/supported/license"
)

func cmdLicense(args []string) int {
	return revlicense.RunLicense(args, licenseCfg)
}
