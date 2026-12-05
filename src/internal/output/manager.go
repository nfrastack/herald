// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package output

import (
	"github.com/nfrastack/herald/internal/log"
	"github.com/nfrastack/herald/internal/stats"

	"fmt"
	"strings"
)

var mgrLog = log.NewScopedLogger("[output/manager]", "")

type Mutation struct {
	Source     string // input profile / actor that caused the change
	Op         string // "write" or "remove"
	Domain     string
	Hostname   string
	RecordType string
	Target     string
	TTL        int
	Profiles   []string
	Error      string
}

var MutationHook func(Mutation)

func notifyMutation(m Mutation) {
	if MutationHook == nil {
		return
	}
	MutationHook(m)
}

func (om *OutputManager) WriteRecordToOutputs(allowedOutputs []string, domain, hostname, target, recordType string, ttl int, source string, proxied bool, overwrite bool) error {
	om.mutex.RLock()
	defer om.mutex.RUnlock()

	if len(allowedOutputs) == 0 {
		mgrLog.With("action", "record.skip", "domain", domain).Warn("outputs allowed: none, skipping write: %s", hostname)
		return nil
	}

	mgrLog.With("action", "domain.route", "domain", domain, "source", source).Debug("record write: hostname='%s', target='%s', recordType='%s', ttl=%d, proxied=%t, allowedOutputs=%v", hostname, target, recordType, ttl, proxied, allowedOutputs)

	writtenCount := 0
	var errors []string

	for _, outputProfile := range allowedOutputs {
		if profile, exists := om.profiles[outputProfile]; exists {
			written, errStr := om.writeToProfile(outputProfile, profile, domain, hostname, target, recordType, ttl, source, proxied, overwrite)
			if errStr != "" {
				errors = append(errors, errStr)
			} else if written {
				writtenCount++
			}
		} else {
			mgrLog.With("action", "output.write", "profile", outputProfile).Warn("profile not found")
		}
	}

	if len(errors) > 0 {
		return fmt.Errorf("failed to write to some outputs: %s", strings.Join(errors, "; "))
	}

	if writtenCount > 0 {
		mgrLog.With("action", "output.write").Debug("to %d output profiles", writtenCount)
	}

	if writtenCount > 0 || len(errors) > 0 {
		notifyMutation(Mutation{
			Source: source, Op: "write",
			Domain: domain, Hostname: hostname, RecordType: recordType,
			Target: target, TTL: ttl, Profiles: allowedOutputs,
			Error: strings.Join(errors, "; "),
		})
	}

	return nil
}

func (om *OutputManager) RemoveRecordFromOutputs(allowedOutputs []string, domain, hostname, recordType, source string) error {
	if DryRun() {
		mgrLog.With("action", "dryrun.skip", "domain", domain, "source", source).Debug("removal skipped: %s %s", hostname, recordType)
		return nil
	}

	om.mutex.RLock()
	defer om.mutex.RUnlock()

	if len(allowedOutputs) == 0 {
		mgrLog.With("action", "output.remove").Debug("output profiles specified for removal: none, skipping")
		return nil
	}

	mgrLog.With("action", "domain.route", "domain", domain, "source", source).Debug("record removal: hostname='%s', recordType='%s', allowedOutputs=%v",
		hostname, recordType, allowedOutputs)

	var errors []string
	removedCount := 0

	for _, profileName := range allowedOutputs {
		provider, exists := om.profiles[profileName]
		if !exists {
			errStr := fmt.Sprintf("output profile '%s' not found for domain '%s'", profileName, domain)
			mgrLog.With("action", "output.remove").Error("%s", errStr)
			errors = append(errors, errStr)
			continue
		}

		typ := profileType(provider)
		err := provider.RemoveRecord(domain, hostname, recordType)
		if err != nil {
			errStr := fmt.Sprintf("failed to remove record from profile '%s': %v", profileName, err)
			mgrLog.With("action", "output.remove").Error("%s", errStr)
			errors = append(errors, errStr)
		} else {
			mgrLog.With("action", "output.remove", "profile", profileName).Debug("record from profile")
			removedCount++
			stats.NoteOperation(typ, true)

			om.markChanged(source, profileName)
		}
	}

	if len(errors) > 0 {
		return fmt.Errorf("failed to remove from %d output profiles: %s", len(errors), strings.Join(errors, "; "))
	}

	if removedCount > 0 {
		notifyMutation(Mutation{
			Source: source, Op: "remove",
			Domain: domain, Hostname: hostname, RecordType: recordType,
			Profiles: allowedOutputs,
		})
	}

	return nil
}

func (om *OutputManager) HasProfile(name string) bool {
	om.mutex.RLock()
	defer om.mutex.RUnlock()
	_, exists := om.profiles[name]
	return exists
}

func (om *OutputManager) ListProfileNames() []string {
	om.mutex.RLock()
	defer om.mutex.RUnlock()
	profileNames := make([]string, 0, len(om.profiles))
	for name := range om.profiles {
		profileNames = append(profileNames, name)
	}
	return profileNames
}
