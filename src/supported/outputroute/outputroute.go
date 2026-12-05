// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: LicenseRef-NSLv1

// This file is part of the Supported (Supporter) edition of herald and is
// licensed under the Nfrastack Supporter License v1 (NSLv1).
// It is excluded from the Community build. !community.

//go:build !community

// Package outputroute implements the Supporter-only per-container output
// routing: the nfrastack.herald.output_profile label pins which output
// profile a container's records go to, overriding the domain's outputs.
// Community builds leave the hook unset and ignore the label.
package outputroute

import (
	"strings"

	docker "github.com/nfrastack/herald/internal/input/types/docker"
)

// Label is the container label carrying the output profile name.
const Label = "nfrastack.herald.output_profile"

// Resolve returns the pinned output profile, or "" when the label is
// absent or blank. Validation against existing profiles happens later, at
// the domain write/remove path.
func Resolve(labels map[string]string) string {
	if labels == nil {
		return ""
	}
	return strings.TrimSpace(labels[Label])
}

// Install wires the label resolver into the docker input provider
// (podman and swarm share the same code path).
func Install() {
	docker.OutputProfileHook = Resolve
}
