package checks

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// Reason codes of the certificate findings.
const (
	ReasonCertSoon  = "cert_soon"
	ReasonCertEnded = "cert_ended"
)

// Certificates asks the sites of Nginx, Apache and Caddy for their certificate, on this server. It
// warns when the automatic renewal should have happened long ago.
func Certificates(server assess.Server) Check {
	return newSecretCheck(server).certificates(time.Now)
}

func (c secretCheck) certificates(now func() time.Time) Check {
	return Check{Name: "certificates", Kinds: []string{KindCertificate}, Run: func(ctx context.Context) (Result, error) {
		config, _, installed := c.webServers()
		if !installed {
			return Result{}, nil
		}
		local, err := c.local()
		if err != nil {
			return Result{}, err
		}
		result := Result{}
		scan := secretScan{secretCheck: c, local: local, config: config, result: &Result{}, unchecked: map[string]bool{}}
		scan.findDomains()
		limited, cancel := context.WithTimeout(ctx, secretTotalTime)
		defer cancel()
		asked := map[string]bool{}
		missed := config.dropped
		// As in secretScan.all: the sites of one owner must not always use up the time.
		rand.Shuffle(len(scan.domains), func(i, j int) { scan.domains[i], scan.domains[j] = scan.domains[j], scan.domains[i] })
		for i, domain := range scan.domains {
			if i >= maxSecretDomains || limited.Err() != nil {
				missed++
				continue
			}
			site := slices.IndexFunc(domain.sites, func(s secretSite) bool { return s.tls && !s.inside }) // port 443 first
			if len(domain.sites) == 0 || site < 0 && (domain.hiddenTLS || config.problem != "") {
				missed++ // the part with TLS may be one that we cannot see
				continue
			}
			if site < 0 {
				asked[domain.name] = true
				continue
			}
			certificate := scan.certificate(limited, domain.sites[site], domain.name)
			if certificate == nil {
				missed++
				continue
			}
			asked[domain.name] = true
			if f, bad := judgeCertificate(certificate, domain.name, now()); bad {
				result.Findings = append(result.Findings, f)
			}
		}
		if missed > 0 || config.problem != "" {
			result.Notes = append(result.Notes, assess.Note{Code: "certificates_missed", Params: map[string]string{"count": strconv.Itoa(missed)}})
		}
		known := map[string]bool{}
		for _, domain := range scan.domains {
			known[domain.name] = true
		}
		complete := config.problem == "" && config.dropped == 0
		result.Covers = func(f model.Finding) bool { return asked[f.Subject] || complete && !known[f.Subject] }
		return result, ctx.Err()
	}}
}

// certificate is nil when the site did not answer.
func (s *secretScan) certificate(ctx context.Context, site secretSite, name string) *x509.Certificate {
	ctx, cancel := context.WithTimeout(ctx, s.requestTime)
	defer cancel()
	conn, err := s.connect(ctx, site, name)
	if err != nil {
		return nil
	}
	defer conn.Close()
	secure, ok := conn.(*tls.Conn)
	if !ok || len(secure.ConnectionState().PeerCertificates) == 0 {
		return nil
	}
	return secure.ConnectionState().PeerCertificates[0]
}

// judgeCertificate leaves out those that no visitor could trust anyway: one that
// was signed by itself or is for another name has a reason, such as a proxy in front.
func judgeCertificate(c *x509.Certificate, domain string, now time.Time) (model.Finding, bool) {
	if bytes.Equal(c.RawIssuer, c.RawSubject) || c.VerifyHostname(domain) != nil {
		return model.Finding{}, false
	}
	// Some live only for a week, and are renewed later than the usual ones.
	left, life := c.NotAfter.Sub(now), c.NotAfter.Sub(c.NotBefore)
	day := 24 * time.Hour
	if left >= min(14*day, life/5) {
		return model.Finding{}, false
	}
	severity, reason := model.Yellow, ReasonCertSoon
	if left < min(3*day, life/15) {
		severity = model.Red
	}
	if left <= 0 {
		reason = ReasonCertEnded
	}
	f := finding(KindCertificate, severity, domain, reason)
	f.EndsAt = c.NotAfter
	return f, true
}
