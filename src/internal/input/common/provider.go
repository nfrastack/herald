// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package common

import (
	"github.com/nfrastack/herald/internal/log"

	"context"
	"time"
)

type ProviderOptions struct {
	Name               string
	Interval           time.Duration
	ProcessExisting    bool
	RecordRemoveOnStop bool
	RecordRemoveAfter  time.Duration
	LogLevel           string
	FilterConfig       FilterConfig
	TLS                TLSConfig
}

func ParseProviderOptions(options map[string]string, defaults PollProviderOptions) ProviderOptions {
	parsed := ParsePollProviderOptions(options, defaults)

	filterConfig := DefaultFilterConfig()

	tlsConfig := ParseTLSConfigFromOptions(options)

	return ProviderOptions{
		Name:               parsed.Name,
		Interval:           parsed.Interval,
		ProcessExisting:    parsed.ProcessExisting,
		RecordRemoveOnStop: parsed.RecordRemoveOnStop,
		RecordRemoveAfter:  parsed.RecordRemoveAfter,
		LogLevel:           options["log_level"],
		FilterConfig:       filterConfig,
		TLS:                tlsConfig,
	}
}

type BaseProvider struct {
	name               string
	interval           time.Duration
	processExisting    bool
	recordRemoveOnStop bool
	recordRemoveAfter  time.Duration
	filterConfig       FilterConfig
	tlsConfig          TLSConfig
	ctx                context.Context
	cancel             context.CancelFunc
	running            bool
	logPrefix          string
	logger             *log.ScopedLogger
	lastKnownRecords   map[string]string // hostname:recordType -> target
}

func NewBaseProvider(providerType string, options ProviderOptions) *BaseProvider {
	ctx, cancel := context.WithCancel(context.Background())

	logPrefix := BuildLogPrefix(providerType, options.Name)
	logger := log.NewScopedLogger(logPrefix, options.LogLevel)

	if options.LogLevel != "" {
		logger.With("action", "provider.init").Info("log_level set to: '%s'", options.LogLevel)
	}

	return &BaseProvider{
		name:               options.Name,
		interval:           options.Interval,
		processExisting:    options.ProcessExisting,
		recordRemoveOnStop: options.RecordRemoveOnStop,
		recordRemoveAfter:  options.RecordRemoveAfter,
		filterConfig:       options.FilterConfig,
		tlsConfig:          options.TLS,
		ctx:                ctx,
		cancel:             cancel,
		logPrefix:          logPrefix,
		logger:             logger,
		lastKnownRecords:   make(map[string]string),
	}
}

func (bp *BaseProvider) GetContext() context.Context  { return bp.ctx }
func (bp *BaseProvider) GetLogger() *log.ScopedLogger { return bp.logger }
func (bp *BaseProvider) GetLogPrefix() string         { return bp.logPrefix }
func (bp *BaseProvider) IsRunning() bool              { return bp.running }
func (bp *BaseProvider) SetRunning(running bool)      { bp.running = running }
func (bp *BaseProvider) GetTLSConfig() TLSConfig      { return bp.tlsConfig }

func (bp *BaseProvider) StopPolling() error {
	bp.running = false
	bp.cancel()
	return nil
}
