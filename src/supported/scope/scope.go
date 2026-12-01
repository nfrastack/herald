// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: LicenseRef-NSLv1

// This file is part of the Supported (Supporter) edition of herald and is
// licensed under the Nfrastack Supporter License v1 (NSLv1).
// It is excluded from the Community build. !community.

//go:build !community

// Package scope enforces per-profile allowed_domains lists on docker/podman
// input providers. A rootless user's podman socket gets its own input profile,
// and that profile can only ever publish records inside its allowed domains -
// containers claiming anything else are dropped before domain matching.
package scope

import (
	"strings"

	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/log"
	agplscope "github.com/nfrastack/herald/internal/scope"
)

// Setup snapshots allowed_domains lists from docker/podman input profiles and
// installs the enforcement hook. Profiles without the option are unrestricted
// (domain-side profiles.inputs targeting still applies).
func Setup(cfg *config.ConfigFile) {
	allows := make(map[string][]string)
	if cfg != nil {
		for name, in := range cfg.Inputs {
			switch strings.ToLower(in.Type) {
			case "docker", "podman":
			default:
				if _, ok := in.Options["allowed_domains"]; ok {
					log.NewScopedLogger("[input]", "").With("action", "config.scope", "provider", name).Warn("allowed_domains only applies to docker/podman providers, ignoring")
				}
				continue
			}
			raw, ok := in.Options["allowed_domains"]
			if !ok {
				continue
			}
			list := parseList(raw)
			if len(list) == 0 {
				continue
			}
			allows[name] = list
			log.NewScopedLogger("[input]", "").With("action", "config.scope", "provider", name).Debug("restricted to domains: %v", list)
		}
	}
	if len(allows) == 0 {
		return
	}
	agplscope.Check = func(provider, fqdn string) bool {
		list, ok := allows[provider]
		if !ok {
			return true
		}
		return inScope(fqdn, list)
	}
}

// parseList accepts the option as a comma/space-separated string (the config
// layer flattens provider options to strings), a YAML list, or a single value.
func parseList(v any) []string {
	switch t := v.(type) {
	case string:
		return strings.Fields(strings.ReplaceAll(t, ",", " "))
	case []string:
		return t
	case []any:
		var out []string
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// inScope reports whether fqdn is the domain itself or a subdomain of any
// listed domain (case-insensitive, trailing dots ignored).
func inScope(fqdn string, list []string) bool {
	f := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if f == "" {
		return false
	}
	for _, d := range list {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" {
			continue
		}
		if f == d || strings.HasSuffix(f, "."+d) {
			return true
		}
	}
	return false
}
