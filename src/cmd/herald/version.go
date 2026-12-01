// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/stats"
)

func cmdVersion(args []string) int {
	if len(args) > 0 && strings.EqualFold(args[0], "check") {
		return cmdVersionCheck(args[1:])
	}
	printVersionBlock()
	return 0
}

func printVersionBlock() {
	fmt.Println(versionString(true))
	fmt.Printf("build:   %s\n", buildEdition)
	fmt.Printf("mode:    %s\n", runtimeMode())
	if note := runtimeNote(); note != "" {
		fmt.Printf("note:    %s\n", note)
	}
	fmt.Printf("license: %s\n", licenseLabel())
}

// live update check skipping state
func cmdVersionCheck(_ []string) int {
	cfg := bestEffortLicenseConfig()
	mgr := stats.NewManager(statsSettings(cfg), stateDirOf(cfg), stats.SharedKey())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := mgr.CheckVersionNow(ctx, Version, statsOptions(cfg))
	if err != nil {
		fmt.Fprintf(os.Stderr, "version check failed: %s\n", stats.DescribeError(err))
		return 1
	}
	if resp == nil || resp.Latest == "" {
		fmt.Println("No new version information.")
		return 0
	}
	reportLicenseVerdict(resp.LicenseRevoked)
	maybePrintLicenseWarning(resp.LicenseRevoked)
	if !stats.IsNewer(Version, resp.Latest) {
		fmt.Printf("Already running the latest version (%s).\n", Version)
	} else {
		fmt.Print(updateNotice(resp))
	}
	for _, n := range resp.Notices {
		if n.Text == "" {
			continue
		}
		sev := n.Severity
		if sev == "" {
			sev = "info"
		}
		fmt.Printf("notice [%s]: %s\n", sev, n.Text)
	}
	if img := stats.ImageVersion(); stats.IsImageStale(img, resp.ImageLatest) {
		fmt.Printf("New container image available: %s (running %s)\n", resp.ImageLatest, img)
	}
	if resp.Stable != nil && resp.Stable.Latest != "" && resp.Stable.Latest != resp.Latest &&
		stats.IsNewer(Version, resp.Stable.Latest) {
		fmt.Printf("Stable release available: %s (released %s) - you are running %s\n",
			resp.Stable.Latest, resp.Stable.DateReleased, Version)
	}
	return 0
}

func updateNotice(resp *stats.VersionResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "New version available: %s (released %s)\n", resp.Latest, resp.DateReleased)
	if resp.Critical {
		b.WriteString("This release is marked critical. Upgrade is strongly recommended.\n")
	}
	if resp.DownloadURL != "" {
		fmt.Fprintf(&b, "Download: %s\n", resp.DownloadURL)
	}
	if resp.ChangelogURL != "" {
		fmt.Fprintf(&b, "Changelog: %s\n", resp.ChangelogURL)
	}
	if resp.Message != "" {
		fmt.Fprintf(&b, "%s\n", resp.Message)
	}
	return b.String()
}

func stateDirOf(cfg *config.ConfigFile) string {
	if cfg == nil {
		return ""
	}
	return cfg.ResolveStateDir()
}
