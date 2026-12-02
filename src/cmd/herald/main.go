// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"maps"

	"github.com/nfrastack/herald/internal/api"
	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/domain"
	"github.com/nfrastack/herald/internal/input"
	"github.com/nfrastack/herald/internal/license"
	"github.com/nfrastack/herald/internal/log"
	"github.com/nfrastack/herald/internal/output"
	"github.com/nfrastack/herald/internal/state"
	"github.com/nfrastack/herald/internal/stats"
	"github.com/nfrastack/herald/internal/util"

	"github.com/nfrastack/herald/internal/output/types/dns"
	_ "github.com/nfrastack/herald/internal/output/types/dns/providers"
	_ "github.com/nfrastack/herald/internal/output/types/remote"

	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

var (
	licenseCfg *config.ConfigFile
	statsMgr   *stats.Manager

	Version = "development"

	// buildChannel is set at link time (-X main.buildChannel=stable|beta).
	// It tags usage reports and picks the release channel for update checks.
	buildChannel = "auto"

	BuildTime = "unknown"

	buildCommit = "unknown"
)

func resolveDevVersion() {
	if Version != "development" {
		return
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	var rev string
	dirty := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return
	}
	if len(rev) > 7 {
		rev = rev[:7]
	}
	Version = "dev-" + rev
	if dirty {
		Version += "-dirty"
	}
}

func versionString(showBuild bool) string {
	if showBuild {
		return fmt.Sprintf("%s-%s (built: %s)", Version, buildCommit, BuildTime)
	}
	return Version
}

func IsRunningUnderSystemd() bool {
	return os.Getenv("INVOCATION_ID") != "" || os.Getenv("JOURNAL_STREAM") != ""
}

var (
	configFilePath  = flag.String("config", "", "Path to configuration file")
	configFilePathC = flag.String("c", "", "")
	showVersion     = flag.Bool("version", false, "Show version and exit")
	logLevelFlag    = flag.String("log-level", "", "Set log level (overrides config/env)")
	logFormatFlag   = flag.String("log-format", "", "Set log format text, structured or json (overrides config/env)")
	dryRunFlag      = flag.Bool("dry-run", false, "Simulate DNS record changes without applying them")
	containerFlag   = flag.Bool("container", false, "")
)

func resolveConfigPath() (string, error) {
	configFile := "herald.yml"
	if *configFilePath != "" {
		configFile = *configFilePath
	} else if *configFilePathC != "" {
		configFile = *configFilePathC
	}
	return config.FindConfigFile(configFile)
}

func bestEffortLicenseConfig() *config.ConfigFile {
	p, err := resolveConfigPath()
	if err != nil {
		return nil
	}
	cfg, err := config.LoadConfigFile(p)
	if err != nil {
		return nil
	}
	return cfg
}

func wireLicense(cfg *config.ConfigFile) {
	if cfg != nil && cfg.License != nil && cfg.License.File != "" {
		license.SetLicenseFile(cfg.License.File)
	}
	if cfg != nil {
		license.SetStateDir(cfg.ResolveStateDir())
	}
	licenseCfg = cfg
	startEditionBackgroundServices()
	setupLicenseWatch(cfg)
	setupScopeEnforcement(cfg)
	setupAuditLog(cfg)
	setupVerify(cfg)
}

func main() {
	flag.Lookup("c").Usage = ""

	flag.Parse()

	system := IsRunningUnderSystemd()

	defaultLogTimestamps := true
	if system {
		defaultLogTimestamps = false
	}

	log.Initialize("info", defaultLogTimestamps, "")

	resolveDevVersion()

	if *showVersion {
		printVersionBlock()
		os.Exit(0)
	}

	if flag.NArg() > 0 && flag.Arg(0) == "version" {
		licenseCfg = bestEffortLicenseConfig()
		wireLicense(licenseCfg)
		os.Exit(cmdVersion(flag.Args()[1:]))
	}

	if flag.NArg() > 0 && flag.Arg(0) == "license" {
		licenseCfg = bestEffortLicenseConfig()
		wireLicense(licenseCfg)
		os.Exit(cmdLicense(flag.Args()[1:]))
	}

	if !system && !*containerFlag {
		fmt.Println()
		fmt.Println("             .o88o.                                 .                       oooo")
		fmt.Println("             888 \"\"                                .o8                       888")
		fmt.Println("ooo. .oo.   o888oo  oooo d8b  .oooo.    .oooo.o .o888oo  .oooo.    .ooooo.   888  oooo")
		fmt.Println("`888P\"Y88b   888    `888\"\"8P `P  )88b  d88(  \"8   888   `P  )88b  d88' \"Y8  888 .8P'")
		fmt.Println(" 888   888   888     888      .oP\"888  \"\"Y88b.    888    .oP\"888  888        888888.")
		fmt.Println(" 888   888   888     888     d8(  888  o.  )88b   888 . d8(  888  888   .o8  888 `88b.")
		fmt.Println("o888o o888o o888o   d888b    `Y888\"\"8o 8\"\"888P'   \"888\" `Y888\"\"8o `Y8bod8P' o888o o888o")
		fmt.Println()
	}

	util.Version = Version

	fmt.Printf("Starting Herald version: %s \n", versionString(true))
	fmt.Printf("%s\n", bannerLine())
	fmt.Printf("%s\n", editionLine())
	fmt.Println("For implementation support and consulting visit: https://nfrastack.com/herald")
	fmt.Println()

	log.NewScopedLogger("", "").With("action", "server.start").Trace("build: %s", BuildTime)

	configFilePath, err := resolveConfigPath()
	if err != nil {
		fmt.Printf("[config] Failed to find configuration file: %v\n", err)
		os.Exit(1)
	}

	cfg, err := config.LoadConfigFile(configFilePath)
	if err != nil {
		fmt.Printf("[config] Failed to load configuration: %v\n", err)
		os.Exit(1)
	}

	logTimestamps := defaultLogTimestamps
	if *logLevelFlag != "" {
		cfg.General.LogLevel = *logLevelFlag
	} else if os.Getenv("LOG_LEVEL") != "" {
		cfg.General.LogLevel = os.Getenv("LOG_LEVEL")
	}
	cfg.General.DryRun = *dryRunFlag || strings.ToLower(os.Getenv("DRY_RUN")) == "true"
	output.SetDryRun(cfg.General.DryRun)
	if cfg.General.DryRun {
		log.NewScopedLogger("", "").With("action", "config.load").Warn("dry-run enabled: all DNS, file and remote writes are skipped")
	}

	if val := os.Getenv("LOG_TIMESTAMPS"); val != "" {
		valLower := strings.ToLower(val)
		if valLower == "false" || valLower == "0" || valLower == "no" {
			logTimestamps = false
		} else if valLower == "true" || valLower == "1" || valLower == "yes" {
			logTimestamps = true
		}
	} else if cfg.General.LogTimestampsSet {
		logTimestamps = cfg.General.LogTimestamps
	}

	if cfg.General.LogLevel == "verbose" && cfg.General.LogTimestamps == false {
		log.NewScopedLogger("", "").With("action", "config.validate").Debug("[config] Verbose mode with timestamps disabled in config - consider enabling log_timestamps: true")
	}

	cfg.General.LogTimestamps = logTimestamps

	logFormat := *logFormatFlag
	if logFormat == "" {
		logFormat = os.Getenv("LOG_FORMAT")
	}
	if logFormat == "" {
		logFormat = cfg.General.LogFormat
	}
	if !log.ValidFormat(logFormat) {
		fmt.Printf("[config] Invalid log format '%s': must be text, structured or json\n", logFormat)
		os.Exit(1)
	}

	log.Reinitialize(cfg.General.LogLevel, cfg.General.LogTimestamps, logFormat)

	log.NewScopedLogger("", "").With("action", "config.load").Info("[config] config file: %s", configFilePath)
	log.NewScopedLogger("", "").With("action", "config.load").Debug("[config] logger level: %s, timestamps: %t, format: %s", cfg.General.LogLevel, cfg.General.LogTimestamps, log.ResolveFormat(logFormat))

	config.GlobalConfig = *cfg

	wireLicense(cfg)

	statsMgr = stats.NewManager(statsSettings(cfg), cfg.ResolveStateDir(), stats.SharedKey())
	statsMgr.SetContainer(*containerFlag)
	statsMgr.SetChannel(buildChannel)
	statsMgr.LogStartup()
	opts := statsOptions(cfg)
	statsMgr.MaybeStartBackground(Version, opts, func() (string, error) {
		return statsMgr.BuildReport(Version, statsOptions(cfg), buildReport(cfg))
	})

	output.SetGlobalConfigGetter(func() output.GlobalConfigForOutput {
		return &config.GlobalConfig
	})

	stateDir := cfg.ResolveStateDir()
	var staleAfter time.Duration
	if cfg.StaleAfter != "" {
		if d, err := time.ParseDuration(cfg.StaleAfter); err == nil {
			staleAfter = d
		} else {
			log.NewScopedLogger("", "").With("action", "state.stale").Warn("[state] invalid stale_after '%s', reporting disabled", cfg.StaleAfter)
		}
	}
	state.Init(stateDir, staleAfter)
	if state.Default != nil {
		log.NewScopedLogger("", "").With("action", "state.load").Info("[state] record presence in %s", stateDir)
	}

	domainsInterface := make(map[string]any)
	for k, v := range cfg.Domains {
		domainMap := make(map[string]any)
		domainMap["name"] = v.Name

		if v.Provider != "" {
			domainMap["provider"] = v.Provider
		}

		if v.LogLevel != "" {
			domainMap["log_level"] = v.LogLevel
		}

		if v.Profiles != nil && (len(v.Profiles.Inputs) > 0 || len(v.Profiles.Outputs) > 0) {
			profilesMap := make(map[string]any)
			if len(v.Profiles.Inputs) > 0 {
				profilesMap["inputs"] = v.Profiles.Inputs
			}
			if len(v.Profiles.Outputs) > 0 {
				profilesMap["outputs"] = v.Profiles.Outputs
			}
			domainMap["profiles"] = profilesMap
		}

		inputProfiles := v.GetInputProfiles()
		outputs := v.GetOutputs()

		domainMap["input_profiles"] = inputProfiles
		domainMap["output_profiles"] = outputs

		if v.Record.Type != "" || v.Record.TTL != 0 || v.Record.Target != "" {
			recordMap := make(map[string]any)
			recordMap["type"] = v.Record.Type
			recordMap["ttl"] = v.Record.TTL
			recordMap["target"] = v.Record.Target
			recordMap["update_existing"] = v.Record.UpdateExisting
			recordMap["allow_multiple"] = v.Record.AllowMultiple
			recordMap["proxied"] = v.Record.Proxied
			domainMap["record"] = recordMap
		}

		domainsInterface[k] = domainMap
		log.NewScopedLogger("", "").With("action", "domain.route").Debug("[main] domain interface for '%s': input_profiles=%v, outputs=%v",
			k, inputProfiles, outputs)
	}
	inputsInterface := make(map[string]any)
	for k, v := range cfg.Inputs {
		inputsInterface[k] = v
	}
	outputsInterface := make(map[string]any)
	maps.Copy(outputsInterface, cfg.Outputs)

	dnsProviders := make(map[string]any)
	for _, name := range dns.GetAvailableProviders() {
		dnsProviders[name] = true
	}
	for name := range cfg.Outputs {
		dnsProviders[name] = true
	}

	if err := domain.InitializeDomainSystem(domainsInterface, inputsInterface, outputsInterface, dnsProviders, cfg.General.AllowMissingOutputs, cfg.General.SkipDomainValidation); err != nil {
		log.NewScopedLogger("", "").With("action", "domain.route").Error("[domain] initialize domain system: %v", err)
		os.Exit(1)
	}

	if cfg.API != nil && cfg.API.Enabled {
		apiLogger := log.NewScopedLogger("[api]", cfg.API.LogLevel)
		apiLogger.With("action", "api.listen").Info("server")
		if err := api.StartAPIServer(cfg.API); err != nil {
			log.NewScopedLogger("", "").With("action", "api.listen").Error("[api] start API server: %v", err)
			os.Exit(1)
		}
	}

	outputProfiles := make(map[string]bool)
	for _, domainConfig := range domain.GlobalDomainManager.GetAllDomains() {
		for _, outputProfile := range domainConfig.GetOutputs() {
			outputProfiles[outputProfile] = true
		}
	}

	activeOutputProfiles := make([]string, 0, len(outputProfiles))
	for profile := range outputProfiles {
		activeOutputProfiles = append(activeOutputProfiles, profile)
	}

	if len(activeOutputProfiles) == 0 {
		for profileName := range cfg.Outputs {
			activeOutputProfiles = append(activeOutputProfiles, profileName)
		}
	} else {
		log.NewScopedLogger("", "").With("action", "output.write").Debug("[output] profiles from domain configurations: %v", activeOutputProfiles)
	}

	if err := output.InitializeOutputManagerWithProfiles(cfg.Outputs, activeOutputProfiles); err != nil {
		log.NewScopedLogger("", "").With("action", "provider.init").Error("[output] initialize output manager: %v", err)
		os.Exit(1)
	}

	log.GetLogger().SetShowTimestamps(cfg.General.LogTimestamps)

	if !(cfg.API != nil && cfg.API.Enabled && len(cfg.Inputs) == 0) {
		inputProviders := make(map[string]bool)
		for _, domainConfig := range domain.GlobalDomainManager.GetAllDomains() {
			for _, inputProvider := range domainConfig.GetInputProfiles() {
				inputProviders[inputProvider] = true
			}
		}

		activeInputProfiles := make([]string, 0, len(inputProviders))
		for provider := range inputProviders {
			activeInputProfiles = append(activeInputProfiles, provider)
		}

		if len(activeInputProfiles) == 0 {
			log.NewScopedLogger("", "").With("action", "provider.init").Error("[input] No input providers specified in domain configurations")
			os.Exit(1)
		}

		for _, inputProviderName := range activeInputProfiles {
			if _, exists := cfg.Inputs[inputProviderName]; !exists {
				log.NewScopedLogger("", "").With("action", "provider.init").Error("[input] Input provider '%s' referenced in domains but not found in configuration", inputProviderName)
				os.Exit(1)
			}
		}

		log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] providers from domain configurations: %v", activeInputProfiles)
		inputProviderInstances := []input.Provider{}
		for _, inputProviderName := range activeInputProfiles {
			inputProviderConfig, ok := cfg.Inputs[inputProviderName]
			if !ok {
				log.NewScopedLogger("", "").With("action", "provider.init").Error("[input] Input provider not found in configuration: %s", inputProviderName)
				os.Exit(1)
			}

			inputProviderType := inputProviderConfig.Type
			if inputProviderType == "" {
				inputProviderType = inputProviderName
			}

			log.NewScopedLogger("", "").With("action", "provider.init").Verbose("[input] provider: '%s'", inputProviderName)

			providerOptions := inputProviderConfig.GetOptions(inputProviderName)

			if inputProviderConfig.ExposeContainers {
				providerOptions["expose_containers"] = "true"
				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] expose_containers=true to provider options")
			}

			if filterConfig, exists := inputProviderConfig.Options["filter"]; exists {
				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] filter configuration for %s: %+v", inputProviderName, filterConfig)
			}

			for k, v := range inputProviderConfig.Options {
				if strVal, ok := v.(string); ok {
					providerOptions[k] = strVal
				} else {
					if k == "filter" {
						log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] filter to string for provider %s: %+v", inputProviderName, v)
					}
					providerOptions[k] = fmt.Sprintf("%v", v)
				}
			}

			log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] Provider %s raw config: %+v", inputProviderName, inputProviderConfig)
			log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] Provider %s raw config Options field: %+v", inputProviderName, inputProviderConfig.Options)
			log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] Provider %s final options: %v", inputProviderName, providerOptions)

			if filterOpt, exists := providerOptions["filter"]; exists {
				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] Filter found in final options: %s (type: %T)", filterOpt, filterOpt)

				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] JSON conversion for filter")
				if filterRaw, exists := inputProviderConfig.Options["filter"]; exists {
					if filterJSON, err := json.Marshal(filterRaw); err == nil {
						providerOptions["filter"] = string(filterJSON)
						log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] filter to JSON: %s", string(filterJSON))
					} else {
						log.NewScopedLogger("", "").With("action", "provider.init").Error("[input] convert filter to JSON: %v", err)
					}
				}
			}

			if filterStr, exists := providerOptions["filter"]; exists {
				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] Provider %s filter option (as string): %s", inputProviderName, filterStr)
			}
			if filterRaw, exists := inputProviderConfig.Options["filter"]; exists {
				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] Provider %s filter raw (before conversion): %+v", inputProviderName, filterRaw)
				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] Provider %s filter raw type: %T", inputProviderName, filterRaw)
			}

			log.NewScopedLogger("", "").With("action", "provider.init").Trace("[input] Provider %s options: %v", inputProviderName, util.MaskSensitiveOptions(providerOptions))

			if _, hasFilter := inputProviderConfig.Options["filter"]; hasFilter {
				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] provider %s applying filter configuration", inputProviderName)
			}

			inputProvider, err := input.NewInputProvider(inputProviderType, providerOptions, output.GetOutputManager(), output.GetOutputManager())

			if err != nil {
				log.NewScopedLogger("", "").With("action", "provider.init").Error("[input] initialize provider '%s': %v", inputProviderName, err)
				os.Exit(1)
			}

			if providerWithDomains, ok := inputProvider.(interface {
				SetDomainConfigs(map[string]config.DomainConfig)
			}); ok {
				log.NewScopedLogger("", "").With("action", "domain.route").Debug("[input] domain configs on provider '%s': %+v", inputProviderName, cfg.Domains)
				providerWithDomains.SetDomainConfigs(cfg.Domains)
			} else {
				log.NewScopedLogger("", "").With("action", "domain.skip").Debug("[input] Provider '%s' does not support domain configs", inputProviderName)
			}

			if filterConfig, hasFilter := inputProviderConfig.Options["filter"]; hasFilter {
				log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] filters for %s after creation: %+v", inputProviderName, filterConfig)
			}

			if inputProviderType == "docker" {
				if filterConfig, exists := inputProviderConfig.Options["filter"]; exists {
					log.NewScopedLogger("", "").With("action", "provider.init").Debug("[input] filter configuration for Docker provider %s: %+v", inputProviderName, filterConfig)
				}
			}

			if err := inputProvider.StartPolling(); err != nil {
				log.NewScopedLogger("", "").With("action", "provider.poll").Error("[input] start polling with provider '%s': %v", inputProviderName, err)
				os.Exit(1)
			}

			inputProviderInstances = append(inputProviderInstances, inputProvider)

			log.GetLogger().SetShowTimestamps(cfg.General.LogTimestamps)
		}

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

		<-sigChan
		fmt.Printf("\nShutting down Herald\n")

		shutdownGracefully(inputProviderInstances)
	} else {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		<-sigChan
		fmt.Printf("\nShutting down Herald\n")

		shutdownGracefully(nil)
	}
}

func shutdownGracefully(instances []input.Provider) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	api.ShutdownAPIServers(ctx)
	state.Default.Stop()
	for _, provider := range instances {
		provider.StopPolling()
	}
}
