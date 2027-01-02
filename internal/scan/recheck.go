package scan

import (
	"context"
	"slices"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// Outcome of looking at one finding again.
type Outcome int

const (
	Unknown Outcome = iota // it could not be checked, Notes tell why
	Solved
	Restart // updated on the disk, but the old code still runs
	Still   // Finding is the present state
)

// Checked is the answer to "I have done it".
type Checked struct {
	Outcome Outcome
	Finding model.Finding
	Notes   []assess.Note
	// MayRunOld is set with Solved when it is not known since when the program
	// runs: it may still be the old code.
	MayRunOld bool
}

// Recheck looks again at one finding and saves only what it learns about it.
func Recheck(ctx context.Context, in Input, f model.Finding) (*Checked, error) {
	in.Config.Checks = checkOf(f.Kind)
	seen, err := look(ctx, in, f.ProjectID)
	if err != nil {
		return nil, err
	}
	same := func(other model.Finding) bool { return other.Fingerprint == f.Fingerprint }
	if i := slices.IndexFunc(seen.result.Findings, same); i >= 0 {
		now := seen.result.Findings[i]
		if err := in.Saved.SyncFindings(ctx, in.Now, []model.Finding{now}, func(model.Finding) bool { return false }); err != nil {
			return nil, err
		}
		return &Checked{Outcome: Still, Finding: now}, nil
	}
	if !seen.covers(f) {
		if f.Kind == model.KindPackage && runsOldCode(seen.server, f) {
			return &Checked{Outcome: Restart, Finding: f}, nil
		}
		return &Checked{Outcome: Unknown, Finding: f, Notes: withoutOff(seen.result.Notes)}, nil
	}
	return &Checked{Outcome: Solved, Finding: f, MayRunOld: mayRunOldCode(seen.server, f)}, in.Saved.SyncFindings(ctx, in.Now, nil, same)
}

// mayRunOldCode is for what runsOldCode cannot tell. PHP reads its files again
// for every visitor, so it is left out.
func mayRunOldCode(server assess.Server, f model.Finding) bool {
	return slices.ContainsFunc(server.Projects, func(p model.Project) bool {
		return p.ID == f.ProjectID && p.Stack != "php" && p.Stack != "wordpress" && (p.Running == "unknown" || p.Running == "yes" && p.StartedAt.IsZero())
	})
}

// checkOf switches on only what can find this kind.
func checkOf(kind string) config.Checks {
	switch kind {
	case model.KindPackage:
		return config.Checks{Packages: true}
	case checks.KindOS, checks.KindAutoUpdate, checks.KindReboot, checks.KindRestart:
		return config.Checks{OS: true}
	case checks.KindEOL:
		return config.Checks{EOL: true}
	case checks.KindPort:
		return config.Checks{Ports: true}
	case checks.KindSSH:
		return config.Checks{SSH: true}
	case checks.KindSecretFile:
		return config.Checks{SecretFiles: true}
	case checks.KindDisk:
		return config.Checks{Disks: true}
	case checks.KindCertificate:
		return config.Checks{Certificates: true}
	case checks.KindServerQalqon:
		return config.Checks{NewVersion: true}
	}
	return config.Checks{}
}

// withoutOff drops the notes about the checks that Recheck left out itself.
func withoutOff(notes []assess.Note) []assess.Note {
	off := OffNotes(config.Checks{})
	return slices.DeleteFunc(slices.Clone(notes), func(n assess.Note) bool {
		return slices.ContainsFunc(off, func(o assess.Note) bool { return o.Code == n.Code })
	})
}
