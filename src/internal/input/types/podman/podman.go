// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package podman

import (
	"github.com/nfrastack/herald/internal/domain"
	"github.com/nfrastack/herald/internal/input/types/docker"
)

func NewProvider(profileName string, config map[string]any, outputWriter domain.OutputWriter, outputSyncer domain.OutputSyncer) (docker.Provider, error) {
	settings := make(map[string]any, len(config)+2)
	for k, v := range config {
		settings[k] = v
	}
	if v, ok := settings["api_url"]; !ok || v == "" {
		settings["api_url"] = "unix:///run/podman/podman.sock"
	}
	if v, ok := settings["poll_interval"]; !ok || v == "" {
		settings["poll_interval"] = "30s"
	}
	return docker.NewProvider(profileName, settings, outputWriter, outputSyncer)
}

