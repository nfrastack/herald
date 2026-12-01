// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package audit is the AGPL-side seam for the record-change audit log.
//
// Every record mutation flows through OutputManager.WriteRecordToOutputs and
// RemoveRecordFromOutputs, which report completed changes (and failures) here.
// The Community edition leaves Sink unset, which discards everything.
// Supporter builds install a file sink at startup.
package audit

import "time"

// Entry is a single audited record mutation.
type Entry struct {
	Time       string   `json:"time"`
	Actor      string   `json:"actor"`
	Action     string   `json:"action"`
	Domain     string   `json:"domain"`
	Hostname   string   `json:"hostname"`
	RecordType string   `json:"type"`
	Target     string   `json:"target,omitempty"`
	TTL        int      `json:"ttl,omitempty"`
	Outputs    []string `json:"outputs,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// Sink receives audit entries. A nil Sink discards them.
var Sink func(Entry)

// Record stamps and delivers an entry. It never fails and never blocks the
// write path when no sink is installed.
func Record(e Entry) {
	if Sink == nil {
		return
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339)
	}
	Sink(e)
}
