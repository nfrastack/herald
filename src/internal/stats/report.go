// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package stats

// what this collects
// - which input provider TYPES are configured and how many profiles of each as numeric codes, see the tables in encoding.go
// - which output types + dns providers are configured
// - how many operations each output performed since startup (writes + deletes, ok/fail counters)
// - feature flags that are enabled (eg dry run, allow-missing-outputs, skip-domain-validation, api) - gives me focus to extend new features.
// - domain counts only: total watched, how many names are configured on more than one domain entry, how many 'look' non-routable (.local/.invalid/.internal/...)
// - version, build channel/commit, runtime (os/arch/container/systemd),
// - uptime hours, log level/format, container image tag
//
// what it will never collect:
//
// - domain names, hostnames, record values, TTLs, targets.
// - credentials, tokens, keys, file paths, profile names.
// - anything from inside dns records.
//
// example payload:
//	sv=1 i=9f2c41 t=437 v=3.1.0 d=2026-11-30T12:00:00Z e=LIC-123 h=stable g=8e20095 r=1110 u=72 n=12 x=0/1 i=1:1,2:2 o=1:2:1,2:4:1,3:0:1 w=1:2:40/1 f=00010 l=211
//
// don't believe me? all stats and version check is right here and documented. i also write reports to a local .nfrastat dump file (see dump.go)

import (
	"errors"
	"runtime"
	"sort"
	"strings"
	"time"
)

type RuntimeInfo struct {
	Container bool
	Systemd   bool
}

type LogOptions struct {
	Level  string // debug|info|warn|error
	Format string // text|structured|json
	Type   string // console|file|both
}

type Options struct {
	Version      string
	ImageVersion string // parsed from /container/build/build.log when container
	LicenseID    string // attached so usage per license is measurable
	Channel      string // stable | beta | edge
	GitCommit    string // short sha this binary was built from
	Runtime      RuntimeInfo
	Log          LogOptions
}

// non-routable suffixes: counted, never sent as names
var nonRoutableSuffixes = []string{
	".local", ".invalid", ".internal", ".home.arpa", ".lan", ".localdomain",
}

// usage snapshot the payload is rendered from.
type Report struct {
	Inputs  map[string]string            // profile name -> provider type
	Outputs map[string]map[string]string // profile name -> {type,provider,format}
	Domains []string                     // watched domain names (count)

	DryRun         bool
	AllowMissing   bool
	SkipValidation bool
	API            bool
	APITLS         bool
}

type ReportBuilder struct {
	opts       Options
	instanceID string
	prevVers   string
	uptime     time.Duration
	reported   time.Time
}

func NewReportBuilder(opts Options, instanceID, prevVers string, uptime time.Duration) *ReportBuilder {
	return &ReportBuilder{
		opts:       opts,
		instanceID: instanceID,
		prevVers:   prevVers,
		uptime:     uptime,
		reported:   time.Now().UTC(),
	}
}

// render the payload
func (b *ReportBuilder) Build(r Report) (string, error) {
	dup, nonrout := domainAggregates(r.Domains)

	vs := []string{
		"sv=" + itoa(SchemaVersion),
		"i=" + b.instanceID,
		"t=" + ToolHerald,
		"v=" + b.opts.Version,
		"d=" + b.reported.Format(time.RFC3339),
	}
	if b.prevVers != "" {
		vs = append(vs, "p="+b.prevVers)
	}
	if b.opts.LicenseID != "" {
		vs = append(vs, "e="+b.opts.LicenseID)
	}
	if b.opts.Channel != "" {
		vs = append(vs, "h="+b.opts.Channel)
	}
	if b.opts.GitCommit != "" {
		vs = append(vs, "g="+b.opts.GitCommit)
	}
	vs = append(vs,
		"r="+b.runtimeCode(),
		"u="+itoa(int(b.uptime.Hours())),
		"n="+itoa(len(r.Domains)),
		"x="+itoa(dup)+"/"+itoa(nonrout),
	)
	if in := b.inputsCode(r); in != "" {
		vs = append(vs, "i="+in)
	}
	if out := b.outputsCode(r); out != "" {
		vs = append(vs, "o="+out)
	}
	if w := writesCode(); w != "" {
		vs = append(vs, "w="+w)
	}
	vs = append(vs,
		"f="+b.flagsCode(r),
		"l="+b.logCode(),
	)
	if b.opts.Runtime.Container {
		vs = append(vs, "m="+b.imageVersionCode())
	}
	return strings.Join(vs, " "), nil
}

// count domain entries
// dup = distinct names configured on more than one domain entry.
// nonrout = entries whose name can never resolve publicly.
func domainAggregates(domains []string) (dup, nonrout int) {
	seen := make(map[string]int, len(domains))
	for _, d := range domains {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if name == "" {
			continue
		}
		seen[name]++
		if isNonRoutable(name) {
			nonrout++
		}
	}
	for _, c := range seen {
		if c > 1 {
			dup++
		}
	}
	return dup, nonrout
}

func isNonRoutable(name string) bool {
	if name == "" || !strings.Contains(name, ".") {
		return true
	}
	for _, s := range nonRoutableSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// count how many input profiles per provider type
func (b *ReportBuilder) inputsCode(r Report) string {
	counts := map[string]int{}
	for _, t := range r.Inputs {
		counts[inputTypeCode(t)]++
	}
	return joinCounts(counts)
}

// count output profiles
func (b *ReportBuilder) outputsCode(r Report) string {
	counts := map[string]int{}
	for _, m := range r.Outputs {
		typ := normalize(strField(m, "type"))
		switch typ {
		case "dns":
			counts[outDNS+":"+dnsProviderCode(strField(m, "provider"))]++
		case "file":
			counts[outFile+":"+fileFormatCode(strField(m, "format"))]++
		case "remote":
			counts[outRemote+":"+outOther]++
		case "":
			counts[outOther+":"+outOther]++
		default:
			counts[outOther+":"+outOther]++
		}
	}
	return joinCounts(counts)
}

func strField(m map[string]string, key string) string {
	return m[key]
}

func joinCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool { return numLess(keys[a], keys[b]) })
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+":"+itoa(counts[k]))
	}
	return strings.Join(parts, ",")
}

// stabilize payload formatting
func numLess(a, b string) bool {
	as, bs := strings.Split(a, ":"), strings.Split(b, ":")
	for i := 0; i < len(as) && i < len(bs); i++ {
		ai, aerr := atoiSafe(as[i])
		bi, berr := atoiSafe(bs[i])
		if aerr == nil && berr == nil && ai != bi {
			return ai < bi
		}
		if as[i] != bs[i] {
			return as[i] < bs[i]
		}
	}
	return len(as) < len(bs)
}

var errNotNum = errors.New("not a number")

func atoiSafe(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, errNotNum
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errNotNum
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, nil
}

// feature flags for booleans
func (b *ReportBuilder) flagsCode(r Report) string {
	f := flagNo
	if r.DryRun {
		f = flagYes
	}
	a := flagNo
	if r.AllowMissing {
		a = flagYes
	}
	s := flagNo
	if r.SkipValidation {
		s = flagYes
	}
	p := flagNo
	t := flagNo
	if r.API {
		p = flagYes
		if r.APITLS {
			t = flagYes
		}
	}
	return f + a + s + p + t
}

func (b *ReportBuilder) imageVersionCode() string {
	if v := b.opts.ImageVersion; v != "" {
		return v
	}
	return "0"
}

func (b *ReportBuilder) logCode() string {
	level := logLevelInfo
	switch normalize(b.opts.Log.Level) {
	case "debug", "trace", "verbose":
		level = logLevelDebug
	case "warn", "warning":
		level = logLevelWarn
	case "error":
		level = logLevelError
	}

	format := logFmtText
	switch normalize(b.opts.Log.Format) {
	case "structured":
		format = logFmtStructured
	case "json":
		format = logFmtJSON
	}

	dest := logDestConsole
	switch normalize(b.opts.Log.Type) {
	case "file":
		dest = logDestFile
	case "both":
		dest = logDestBoth
	}
	return level + format + dest
}

func (b *ReportBuilder) runtimeCode() string {
	osCode := osLinux
	switch runtime.GOOS {
	case "windows":
		osCode = osWindows
	case "darwin":
		osCode = osDarwin
	case "freebsd":
		osCode = osFreeBSD
	case "openbsd":
		osCode = osOpenBSD
	}

	archCode := archAmd64
	switch runtime.GOARCH {
	case "arm64":
		archCode = archArm64
	case "arm":
		archCode = archArm
	}

	c := flagNo
	if b.opts.Runtime.Container {
		c = flagYes
	}
	sd := flagNo
	if b.opts.Runtime.Systemd {
		sd = flagYes
	}
	return osCode + archCode + c + sd
}
