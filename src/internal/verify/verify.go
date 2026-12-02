// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package verify is the AGPL-side seam for post-write propagation checking.
//
// After a successful DNS provider write, the output manager hands the written
// record to the Hook. The Community edition leaves Hook unset, which skips
// verification entirely. Supporter builds install a policy runner that polls
// public resolvers and audits the outcome.
package verify

// Request describes a record that was just written to a DNS provider.
type Request struct {
	Profile    string // output profile that was written
	Source     string // input provider profile or API client that caused it
	Domain     string
	Hostname   string
	RecordType string
	Target     string
}

// FQDN returns the fully qualified name that was written.
func (r Request) FQDN() string {
	if r.Hostname == "" || r.Hostname == "@" {
		return r.Domain
	}
	return r.Hostname + "." + r.Domain
}

// Hook receives written records for verification. A nil Hook skips it.
// Implementations must not block the write path; run checks asynchronously.
var Hook func(Request)

// Verify hands a written record to the installed hook, if any.
func Verify(r Request) {
	if Hook == nil {
		return
	}
	Hook(r)
}
