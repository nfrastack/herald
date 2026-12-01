// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package stats

// herald usage-stats + version-check payload encoding
// outputs payload with counts and type codes only. never anything identifying like domain names, hostnames, record values, ips, credentials, paths, profile names or any other user data. it's really not interesting.

import (
	"strings"
)

// product code
const ToolHerald = "437"

// payload schema version
const SchemaVersion = 1

// input provider types
var inputTypeCodes = map[string]string{
	"caddy":     "1",
	"docker":    "2",
	"file":      "3",
	"podman":    "4",
	"remote":    "5",
	"system":    "6",
	"tailscale": "7",
	"traefik":   "8",
	"zerotier":  "9",
}

// output types
const (
	outDNS    = "1"
	outFile   = "2"
	outRemote = "3"
	outOther  = "0"
)

// dns providers
var dnsProviderCodes = map[string]string{
	"azure": "1", "cloudflare": "2", "digitalocean": "3", "easydns": "4",
	"external": "5", "gandi": "6", "godaddy": "7", "google": "8",
	"hetzner": "9", "linode": "10", "ovh": "11", "porkbun": "12",
	"powerdns": "13", "rfc2136": "14", "route53": "15", "spaceship": "16",
	"technitium": "17", "vultr": "18",
}

// file output formats
var fileFormatCodes = map[string]string{
	"hosts": "1", "json": "2", "yaml": "3", "zone": "4",
}

// runtime - 4 digit "os arch container systemd"
const (
	osLinux   = "1"
	osWindows = "2"
	osDarwin  = "3"
	osFreeBSD = "4"
	osOpenBSD = "5"

	archAmd64 = "1"
	archArm64 = "2"
	archArm   = "3"

	flagYes = "1"
	flagNo  = "0"
)

// log options - 3 digit "level format destination"
const (
	logLevelDebug = "1"
	logLevelInfo  = "2"
	logLevelWarn  = "3"
	logLevelError = "4"

	logFmtText       = "1"
	logFmtStructured = "2"
	logFmtJSON       = "3"

	logDestConsole = "1"
	logDestFile    = "2"
	logDestBoth    = "3"
)

func CheckPayload(tool, version string, opts Options) string {
	parts := []string{"t=" + tool, "v=" + version}
	if opts.Runtime.Container {
		parts = append(parts, "c=1")
	}
	if opts.ImageVersion != "" {
		parts = append(parts, "m="+opts.ImageVersion)
	}
	if opts.LicenseID != "" {
		parts = append(parts, "l="+opts.LicenseID)
	}
	if opts.Channel != "" {
		parts = append(parts, "h="+opts.Channel)
	}
	if opts.GitCommit != "" {
		parts = append(parts, "g="+opts.GitCommit)
	}
	return strings.Join(parts, " ")
}

func inputTypeCode(t string) string {
	if c, ok := inputTypeCodes[normalize(t)]; ok {
		return c
	}
	return outOther
}

func dnsProviderCode(p string) string {
	if c, ok := dnsProviderCodes[normalize(p)]; ok {
		return c
	}
	return outOther
}

func fileFormatCode(f string) string {
	if c, ok := fileFormatCodes[normalize(f)]; ok {
		return c
	}
	return outOther
}

// maps a runtime tracker type to type:detail
func trackerTypeCode(typ string) string {
	name := ""
	if i := strings.IndexByte(typ, ':'); i >= 0 {
		typ, name = typ[:i], typ[i+1:]
	}
	switch normalize(typ) {
	case "dns":
		return outDNS + ":" + dnsProviderCode(name)
	case "file":
		return outFile + ":" + outOther
	case "remote":
		return outRemote + ":" + outOther
	default:
		return outOther + ":" + outOther
	}
}

func normalize(s string) string {
	if s == "" {
		return ""
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			c = c + ('a' - 'A')
		case c == ' ' || c == '-' || c == '_':
			continue
		}
		b = append(b, c)
	}
	return string(b)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
