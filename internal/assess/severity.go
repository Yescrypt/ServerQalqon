package assess

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// The rules that decide the severity, then what changes or explains it. The
// texts shown to the owner are chosen by these codes.
const (
	ReasonMalicious      = "malicious"
	ReasonKEV            = "kev"
	ReasonCriticalRemote = "critical_remote"
	ReasonCritical       = "critical"
	ReasonHigh           = "high"
	ReasonEPSS           = "epss"
	ReasonUnknown        = "unknown_severity"
	ReasonOutdated       = "outdated" // WordPress only: no known problem, but a newer version
	ReasonMinor          = "minor"

	ReasonExposureUnknown = "exposure_unknown" // counted as open to the internet
	ReasonDev             = "dev"
	ReasonNotRunning      = "not_running"
	ReasonIndirect        = "indirect"
	ReasonLockOnly        = "lock_only" // the lock file was read, not the installed packages
)

// reasonOrder is the order in which they are shown.
var reasonOrder = []string{ReasonMalicious, ReasonKEV, ReasonCriticalRemote, ReasonCritical, ReasonHigh, ReasonEPSS,
	ReasonUnknown, ReasonMinor, ReasonOutdated, ReasonExposureUnknown, ReasonDev, ReasonNotRunning, ReasonIndirect, ReasonLockOnly}

func sortReasons(reasons map[string]bool) []string {
	return slices.SortedFunc(maps.Keys(reasons), func(a, b string) int {
		return slices.Index(reasonOrder, a) - slices.Index(reasonOrder, b)
	})
}

const epssHigh = 0.5

// How bad a vulnerability is by itself, whatever the server looks like.
type level int

const (
	levelUnknown level = iota
	levelMinor         // medium or less
	levelHigh
	levelCritical
)

// levelOf takes the worse one of the word and the score.
func levelOf(v feeds.Vulnerability) level {
	found := levelUnknown
	switch v.Severity {
	case "critical":
		found = levelCritical
	case "high":
		found = levelHigh
	case "moderate", "medium", "low", "negligible":
		found = levelMinor
	}
	for _, text := range v.CVSS {
		parsed, ok := parseCVSS(text)
		if !ok {
			continue
		}
		score, ok := parsed.score()
		switch {
		case !ok: // version 4 has only the word
		case score >= 9:
			found = max(found, levelCritical)
		case score >= 7:
			found = max(found, levelHigh)
		default:
			found = max(found, levelMinor)
		}
	}
	if found == levelMinor && !v.Complete {
		return levelUnknown // the missing part can be the bad one
	}
	return found
}

// remote: an attacker needs neither a login nor the help of a user.
func remote(v feeds.Vulnerability) bool {
	return slices.ContainsFunc(v.CVSS, func(text string) bool {
		parsed, ok := parseCVSS(text)
		return ok && parsed.remote()
	})
}

// askEPSS asks only for those whose severity it could change.
func (a *assessor) askEPSS(ctx context.Context, plans []*plan) error {
	ask := []string{}
	for _, p := range plans {
		for _, v := range p.vulns {
			if levelOf(v) != levelMinor {
				continue
			}
			for _, cve := range v.CVEs {
				if _, known := a.epss[cve]; !known {
					ask = append(ask, cve)
				}
			}
		}
	}
	if len(ask) == 0 {
		return nil
	}
	found, err := a.data.EPSS(ctx, ask)
	if err != nil {
		return err
	}
	maps.Copy(a.epss, found)
	return nil
}

// judgeOne applies the rules from top to bottom, the first one that fits counts.
func (a *assessor) judgeOne(v feeds.Vulnerability, exposed exposure) (model.Severity, string) {
	exploited := func(cve string) bool { _, ok := a.kev.CVEs[cve]; return ok }
	likely := func(cve string) bool { return a.epss[cve].Known && a.epss[cve].Value >= epssHigh }
	bad := levelOf(v)
	switch {
	case v.Malicious:
		return model.Red, ReasonMalicious
	case slices.ContainsFunc(v.CVEs, exploited), slices.ContainsFunc(v.Mentioned, exploited):
		return model.Red, ReasonKEV
	case bad == levelCritical && remote(v) && exposed != exposedNo:
		return model.Red, ReasonCriticalRemote
	case bad == levelCritical:
		return model.Yellow, ReasonCritical
	case bad == levelHigh:
		return model.Yellow, ReasonHigh
	case slices.ContainsFunc(v.CVEs, likely):
		return model.Yellow, ReasonEPSS
	case bad == levelUnknown:
		return model.Yellow, ReasonUnknown
	}
	return model.Grey, ReasonMinor
}

// judge sets the severity and the reasons of one installed version. The
// reasons are those of the worst vulnerabilities, and what lowered them.
func (a *assessor) judge(p *plan, project model.Project, exposed exposure) {
	reasons := map[string]bool{}
	for _, v := range p.vulns {
		severity, reason := a.judgeOne(v, exposed)
		if severity.Rank() > p.severity.Rank() {
			p.severity = severity
			clear(reasons)
			p.cwes, p.summary = nil, v.Summary
		}
		if severity == p.severity {
			reasons[reason] = true
			p.cwes = append(p.cwes, v.CWEs...)
		}
	}
	if reasons[ReasonCriticalRemote] && exposed == exposedUnknown {
		reasons[ReasonExposureUnknown] = true
	}
	if !reasons[ReasonMalicious] { // it has done its harm already when it was installed
		if p.installed.Dev && p.severity.Rank() > model.Grey.Rank() {
			p.severity = model.Grey
			reasons[ReasonDev] = true
		}
		if project.Running == "no" && p.severity == model.Red {
			p.severity = model.Yellow
			reasons[ReasonNotRunning] = true
		}
	}
	p.reasons = sortReasons(reasons)
}

type exposure int

const (
	exposedUnknown exposure = iota // counted as yes
	exposedYes
	exposedNo
)

// Programs that pass requests from the internet on to projects.
var webServers = []string{"nginx", "apache2", "httpd", "caddy", "traefik", "haproxy"}

// quietPrograms listen on most servers and never belong to a project.
var quietPrograms = []string{"sshd", "systemd-resolved", "systemd-network", "dhclient", "chronyd", "ntpd"}

// exposureOf tells whether requests from the internet can reach a project. A
// port on the host is not connected to a project by the collector, so a
// listener that nobody can name makes the answer unknown and not "no".
func exposureOf(project model.Project, server Server) exposure {
	answer := exposedNo
	for _, c := range server.Containers {
		for _, port := range c.Ports {
			if port.HostPort == 0 || !public(port.HostAddress) {
				continue
			}
			if c.ID == project.ContainerID || port.HostPort == 80 || port.HostPort == 443 {
				return exposedYes
			}
			answer = exposedUnknown // it can pass requests on
		}
	}
	for _, port := range server.Ports {
		if !strings.HasPrefix(port.Proto, "tcp") || !public(port.Address) {
			continue
		}
		if (port.Port == 80 || port.Port == 443) && slices.Contains(webServers, port.Process) {
			return exposedYes
		}
		quiet := slices.Contains(quietPrograms, port.Process) ||
			port.Process == "systemd" && port.Port == 22 || // it can listen for any service, here for sshd
			port.Process == "docker-proxy" // those are in the containers
		if !quiet {
			answer = exposedUnknown
		}
	}
	if !server.NetworkRead {
		return exposedUnknown
	}
	return answer
}

// public: every address that is not only for the server itself. A private
// address counts, because in most clouds the public one leads to it.
func public(address string) bool {
	ip, err := netip.ParseAddr(address)
	return err != nil || !ip.Unmap().IsLoopback()
}
