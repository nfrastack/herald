// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scope is the AGPL-side seam for input-provider domain scoping.
//
// A provider profile (e.g. a rootless user's podman socket) can be restricted
// to an allowed_domains list so its containers can never claim records outside
// those domains. The Community edition leaves Check unset, which allows
// everything here; domain-side profiles.inputs targeting still applies in both
// editions. Supporter builds install an enforcement function at startup.
package scope

// Check reports whether provider may publish records for fqdn.
// A nil Check means no input-side restriction.
var Check func(provider, fqdn string) bool

// Allowed reports whether provider may publish fqdn.
func Allowed(provider, fqdn string) bool {
	if Check == nil {
		return true
	}
	return Check(provider, fqdn)
}
