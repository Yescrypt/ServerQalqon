package advice

import (
	"regexp"
	"strings"
)

// template is how one package manager updates one package.
type template struct {
	name  *regexp.Regexp
	files []string // copied before the update: only those that surely exist
	// Both get a checked name and version. indirect is nil when it is the same.
	direct, indirect   func(name, version string) []string
	note, indirectNote string
}

var templates = map[string]template{
	"go": {
		name: goName, files: []string{"go.mod", "go.sum"},
		// The same for an indirect module. OSV writes versions without "v".
		direct: func(name, version string) []string {
			return []string{"go get " + quote(name+"@v"+strings.TrimPrefix(version, "v")), "go mod tidy"}
		},
		note: "commands.go_rebuild",
	},
	"bundler": {
		name: gemName, files: []string{"Gemfile", "Gemfile.lock"},
		// It has no way to name a version, the range in the Gemfile decides.
		direct: func(name, _ string) []string {
			return []string{"bundle update --conservative " + quote(name)}
		},
		note: "commands.bundle_range",
	},
	"npm": {
		// Not the lock file: it can also be npm-shrinkwrap.json.
		name: npmName, files: []string{"package.json"},
		direct: func(name, version string) []string {
			return []string{"npm install -- " + quote(name+"@"+version)}
		},
		indirect:     override("overrides", "npm"),
		indirectNote: "commands.override",
	},
	"pnpm": {
		name: npmName, files: []string{"package.json", "pnpm-lock.yaml"},
		direct: func(name, version string) []string {
			return []string{"pnpm update " + quote(name+"@"+version)}
		},
		indirect:     override("pnpm.overrides", "pnpm"),
		indirectNote: "commands.override_pnpm",
	},
	"yarn": {
		name: npmName, files: []string{"package.json", "yarn.lock"},
		// Yarn 2+ does not know "upgrade" and stops, the note tells its command.
		direct: func(name, version string) []string {
			return []string{"yarn upgrade " + quote(name+"@"+version)}
		},
		note:         "commands.yarn",
		indirect:     override("resolutions", "yarn"),
		indirectNote: "commands.override",
	},
	"composer": {
		name: composerName, files: []string{"composer.json", "composer.lock"},
		direct: func(name, version string) []string {
			// First the rule in composer.json, then exactly the version that
			// was checked: a newer one may have problems of its own.
			return append([]string{"composer require --no-update -- " + quote(name+":^"+version)}, composerUpdate(name, version)...)
		},
		indirect:     composerUpdate,
		indirectNote: "commands.indirect",
	},
	"pip": {
		name: pythonName, files: []string{"requirements.txt"},
		// The place of the virtual environment is not known, this one is usual.
		direct: func(name, version string) []string {
			return []string{"venv/bin/python -m pip install -- " + quote(name+"=="+version)}
		},
		note: "commands.pip",
	},
	"poetry": {
		name: pythonName, files: []string{"poetry.lock"},
		// Not "poetry add": it would drop the extras and the group of the package.
		direct: func(name, _ string) []string {
			return []string{"poetry update -- " + quote(name)}
		},
		note: "commands.poetry_range",
	},
	"uv": {
		name: pythonName, files: []string{"uv.lock"},
		direct: func(name, version string) []string {
			return []string{
				"uv lock --upgrade-package " + quote(name+"=="+version),
				"uv sync --inexact", // without it uv removes the extras
			}
		},
		note: "commands.uv_range",
	},
}

// override forces a version on the packages that brought this one. All three
// managers read it from package.json, and npm comes with Node.js, so its editor
// is used instead of asking the owner to change JSON by hand.
func override(field, manager string) func(name, version string) []string {
	return func(name, version string) []string {
		return []string{"npm pkg set -- " + quote(field+"["+name+"]="+version), manager + " install"}
	}
}

func composerUpdate(name, version string) []string {
	return []string{"composer update --with-dependencies --with " + quote(name+":"+version) + " -- " + quote(name)}
}

// Package managers run code of the project and of its packages. As root that
// would give the server to everybody who can write into the folder, so they run
// as its owner. He is read from the folder after "cd", not from its path, which
// could be exchanged for a link in between. "setsid" takes the terminal away
// from them: with it, a script of a package could type commands into the shell
// of root. It comes after sudo, which may need the terminal for the password.
const asOwner = `sudo -u "$(stat -c %U .)" -H setsid -w `

// notRoot stops in a folder of root. Somebody could have exchanged the project
// for a link to a place such as /tmp after the scan: that folder belongs to
// root, but everybody can put a package.json with a script of his own there.
const notRoot = `[ "$(stat -c %u .)" -ne 0 ]`

// block joins all steps with "&&": the first error stops the rest, and the
// shell reads all lines before it runs the first, so no program can swallow
// the lines after it.
func block(folder string, files, update []string) []string {
	lines := []string{"cd -- " + quote(folder), notRoot}
	for _, file := range files {
		lines = append(lines, asOwner+"cp "+file+" "+file+".old")
	}
	for _, command := range update {
		lines = append(lines, asOwner+command)
	}
	for i := range lines[:len(lines)-1] {
		lines[i] += " &&"
	}
	return lines
}
