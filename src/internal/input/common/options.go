// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package common

import (
	"os"
	"strings"
	"time"
)

type PollProviderOptions struct {
	Interval           time.Duration
	ProcessExisting    bool
	RecordRemoveOnStop bool
	RecordRemoveAfter  time.Duration
	Name               string
}

func ParsePollProviderOptions(options map[string]string, defaults PollProviderOptions) PollProviderOptions {
	parsed := defaults
	if v, ok := options["interval"]; ok && v != "" {
		intervalStr := v
		if _, err := time.ParseDuration(intervalStr); err != nil {
			if _, err2 := time.ParseDuration(intervalStr + "s"); err2 == nil {
				intervalStr = intervalStr + "s"
			}
		}
		if d, err := time.ParseDuration(intervalStr); err == nil {
			parsed.Interval = d
		}
	}
	if v, ok := options["process_existing"]; ok {
		parsed.ProcessExisting = strings.ToLower(v) == "true" || v == "1"
	}
	if v, ok := options["record_remove_on_stop"]; ok {
		parsed.RecordRemoveOnStop = strings.ToLower(v) == "true" || v == "1"
	}
	if v, ok := options["record_remove_after"]; ok && v != "" {
		removeAfter := v
		if _, err := time.ParseDuration(removeAfter); err != nil {
			if _, err2 := time.ParseDuration(removeAfter + "s"); err2 == nil {
				removeAfter = removeAfter + "s"
			}
		}
		if d, err := time.ParseDuration(removeAfter); err == nil && d >= 0 {
			parsed.RecordRemoveAfter = d
		}
	}
	if v, ok := options["name"]; ok && v != "" {
		parsed.Name = v
	}
	return parsed
}

func GetOptionOrEnv(options map[string]string, key, envKey, defaultValue string) string {
	var value string

	if val, exists := options[key]; exists && val != "" {
		value = val
	} else {
		allowedEnvVars := map[string]bool{
			"DRY_RUN":        true,
			"LOG_LEVEL":      true,
			"LOG_TIMESTAMPS": true,
		}

		if allowedEnvVars[envKey] {
			if envVal := os.Getenv(envKey); envVal != "" {
				value = envVal
			}
		}
	}

	if value == "" {
		value = defaultValue
	}

	value = ReadFileValue(value)

	return value
}
