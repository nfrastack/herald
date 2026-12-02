// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: LicenseRef-NSLv1

// This file is part of the Supported (Supporter) edition of herald and is
// licensed under the Nfrastack Supporter License v1 (NSLv1).
// It is excluded from the Community build. !community.

//go:build !community

// Package verify implements Supporter-only post-write propagation checking.
//
// Output profiles with a `test:` block get their DNS writes verified against
// public resolvers: after a grace period the expected value is polled until
// every resolver agrees or the timeout (plus bounded retries) is exhausted.
// Passing and failing runs are recorded in the audit log. On final failure
// the policy disposition applies: keep the record, or attempt removal.
package verify

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	agplaudit "github.com/nfrastack/herald/internal/audit"
	"github.com/nfrastack/herald/internal/config"
	"github.com/nfrastack/herald/internal/log"
	"github.com/nfrastack/herald/internal/output"
	agplverify "github.com/nfrastack/herald/internal/verify"
)

var verifyLog = log.NewScopedLogger("[verify]", "")

// Policy is the parsed `test:` block of one output profile.
type Policy struct {
	Check      bool
	Resolvers  []string
	CheckAfter time.Duration
	Interval   time.Duration
	Timeout    time.Duration
	Retries    int
	RetryAfter time.Duration
	OnFail     string // keep | revert
}

func defaultPolicy() Policy {
	return Policy{
		Resolvers:  []string{"1.1.1.1", "8.8.8.8"},
		CheckAfter: 5 * time.Second,
		Interval:   5 * time.Second,
		Timeout:    90 * time.Second,
		Retries:    2,
		RetryAfter: 60 * time.Second,
		OnFail:     "keep",
	}
}

// Setup snapshots `test:` blocks from output profiles and installs the hook.
// Profiles without the block (or with check disabled) are never verified.
func Setup(cfg *config.ConfigFile) {
	policies := make(map[string]Policy)
	if cfg != nil {
		for name, raw := range cfg.Outputs {
			profile, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			testRaw, ok := profile["test"]
			if !ok {
				continue
			}
			testMap, ok := testRaw.(map[string]any)
			if !ok {
				continue
			}
			p := parsePolicy(testMap)
			if !p.Check {
				continue
			}
			policies[name] = p
			verifyLog.With("action", "config.verify", "profile", name).Debug("propagation checks on, resolvers=%v timeout=%v retries=%d on_fail=%s",
				p.Resolvers, p.Timeout, p.Retries, p.OnFail)
		}
	}
	if len(policies) == 0 {
		return
	}
	agplverify.Hook = func(r agplverify.Request) {
		p, ok := policies[r.Profile]
		if !ok {
			return
		}
		go run(r, p)
	}
}

func parsePolicy(m map[string]any) Policy {
	p := defaultPolicy()
	if v, ok := m["check"]; ok {
		p.Check = asBool(v)
	}
	if v, ok := m["resolvers"]; ok {
		if list := asStringList(v); len(list) > 0 {
			p.Resolvers = list
		}
	}
	if v, ok := m["check_after"]; ok {
		if d, ok := asDuration(v); ok {
			p.CheckAfter = d
		}
	}
	if v, ok := m["interval"]; ok {
		if d, ok := asDuration(v); ok && d > 0 {
			p.Interval = d
		}
	}
	if v, ok := m["timeout"]; ok {
		if d, ok := asDuration(v); ok && d > 0 {
			p.Timeout = d
		}
	}
	if v, ok := m["retries"]; ok {
		if n, ok := asInt(v); ok && n >= 0 {
			p.Retries = n
		}
	}
	if v, ok := m["retry_after"]; ok {
		if d, ok := asDuration(v); ok && d >= 0 {
			p.RetryAfter = d
		}
	}
	if v, ok := m["on_fail"]; ok {
		if s, ok := v.(string); ok {
			s = strings.ToLower(strings.TrimSpace(s))
			if s == "keep" || s == "revert" {
				p.OnFail = s
			}
		}
	}
	for i, r := range p.Resolvers {
		if !strings.Contains(r, ":") {
			p.Resolvers[i] = r + ":53"
		}
	}
	return p
}

func asBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s == "true" || s == "yes" || s == "1"
	default:
		return false
	}
}

func asStringList(v any) []string {
	switch t := v.(type) {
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
	case string:
		return strings.Fields(strings.ReplaceAll(t, ",", " "))
	default:
		return nil
	}
}

func asDuration(v any) (time.Duration, bool) {
	switch t := v.(type) {
	case string:
		if d, err := time.ParseDuration(strings.TrimSpace(t)); err == nil {
			return d, true
		}
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return time.Duration(n) * time.Second, true
		}
	case int:
		return time.Duration(t) * time.Second, true
	case int64:
		return time.Duration(t) * time.Second, true
	case float64:
		return time.Duration(t * float64(time.Second)), true
	}
	return 0, false
}

func asInt(v any) (int, bool) {
	switch t := v.(type) {
	case int:
		return t, true
	case int64:
		return int(t), true
	case float64:
		return int(t), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n, true
		}
	}
	return 0, false
}

// run executes the check cycles for one written record. It never blocks the
// write path and never panics out; every outcome is audited.
func run(r agplverify.Request, p Policy) {
	if r.RecordType != "A" && r.RecordType != "AAAA" && r.RecordType != "CNAME" {
		verifyLog.With("action", "verify.skip", "profile", r.Profile).Debug("record type %s not verifiable, skipping %s", r.RecordType, r.FQDN())
		return
	}
	time.Sleep(p.CheckAfter)
	var lastErr string
	for attempt := 0; attempt <= p.Retries; attempt++ {
		if attempt > 0 {
			time.Sleep(p.RetryAfter)
		}
		ok, detail := pollUntilAgree(r, p)
		if ok {
			audit(r, "")
			verifyLog.With("action", "verify.ok", "profile", r.Profile).Debug("propagation confirmed for %s %s (attempt %d)", r.FQDN(), r.RecordType, attempt+1)
			return
		}
		lastErr = detail
		verifyLog.With("action", "verify.fail", "profile", r.Profile).Debug("propagation check failed for %s %s (attempt %d): %s", r.FQDN(), r.RecordType, attempt+1, detail)
	}
	if p.OnFail == "revert" {
		revert(r, lastErr)
		return
	}
	audit(r, lastErr)
}

// pollUntilAgree polls resolvers until all agree or the timeout expires.
func pollUntilAgree(r agplverify.Request, p Policy) (bool, string) {
	deadline := time.Now().Add(p.Timeout)
	interval := p.Interval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	var last string
	for {
		ok, detail := checkOnce(r, p.Resolvers)
		if ok {
			return true, ""
		}
		last = detail
		if time.Now().Add(interval).After(deadline) {
			return false, last
		}
		time.Sleep(interval)
	}
}

// checkOnce queries every resolver once; all must agree with the expectation.
func checkOnce(r agplverify.Request, resolvers []string) (bool, string) {
	qtype := dns.TypeA
	switch r.RecordType {
	case "AAAA":
		qtype = dns.TypeAAAA
	case "CNAME":
		qtype = dns.TypeCNAME
	}
	var dissent []string
	for _, resolver := range resolvers {
		answers, err := query(resolver, r.FQDN(), qtype)
		if err != nil {
			dissent = append(dissent, fmt.Sprintf("%s: query failed (%v)", resolver, err))
			continue
		}
		if ok, got := matchAnswer(answers, r.RecordType, r.Target); !ok {
			dissent = append(dissent, fmt.Sprintf("%s: got %s, expected %s", resolver, got, r.Target))
		}
	}
	if len(dissent) > 0 {
		return false, strings.Join(dissent, "; ")
	}
	return true, ""
}

// query asks one resolver for qtype records.
func query(resolver, fqdn string, qtype uint16) ([]dns.RR, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(fqdn), qtype)
	c := new(dns.Client)
	c.Timeout = 5 * time.Second
	resp, _, err := c.Exchange(m, resolver)
	if err != nil {
		return nil, err
	}
	return resp.Answer, nil
}

// matchAnswer reports whether answers confirm the expected target.
func matchAnswer(answers []dns.RR, recordType, expected string) (bool, string) {
	switch recordType {
	case "A", "AAAA":
		want := net.ParseIP(expected)
		if want == nil {
			return false, "unparseable expected IP"
		}
		var got []string
		for _, a := range answers {
			switch t := a.(type) {
			case *dns.A:
				got = append(got, t.A.String())
			case *dns.AAAA:
				got = append(got, t.AAAA.String())
			}
		}
		if len(got) == 0 {
			return false, "no address answers"
		}
		for _, g := range got {
			if g == want.String() {
				return true, g
			}
		}
		return false, strings.Join(got, ",")
	case "CNAME":
		want := strings.ToLower(strings.TrimSuffix(expected, "."))
		for _, a := range answers {
			if t, ok := a.(*dns.CNAME); ok {
				g := strings.ToLower(strings.TrimSuffix(t.Target, "."))
				if g == want {
					return true, g
				}
				return false, g
			}
		}
		return false, "no CNAME answers"
	default:
		return false, "unsupported type"
	}
}

// revert attempts to remove a record that never propagated.
func revert(r agplverify.Request, reason string) {
	om := output.GetGlobalOutputManager()
	if om == nil {
		audit(r, "revert skipped, no output manager: "+reason)
		return
	}
	err := om.RemoveRecordFromOutputs([]string{r.Profile}, r.Domain, r.Hostname, r.RecordType, r.Source)
	if err != nil {
		audit(r, "revert failed: "+err.Error()+" (verify: "+reason+")")
		return
	}
	audit(r, "reverted after failed verification: "+reason)
}

func audit(r agplverify.Request, errDetail string) {
	agplaudit.Record(agplaudit.Entry{
		Actor: r.Source, Action: "verify",
		Domain: r.Domain, Hostname: r.Hostname, RecordType: r.RecordType,
		Target: r.Target, Outputs: []string{r.Profile}, Error: errDetail,
	})
}
