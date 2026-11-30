// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package common

type Record struct {
	Type    string
	Name    string
	Target  string
	TTL     int
	Proxied bool
}
