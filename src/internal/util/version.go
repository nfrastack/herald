// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package util

var Version = "development"

func UserAgent() string {
	return "nfrastack/herald/" + Version
}
