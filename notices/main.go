// Command notices writes THIRD-PARTY-NOTICES.txt: fermix-sip's own licence,
// the Go standard library's, then every module the four release targets
// compile in, with its version, licence expression and licence files. CI
// and the release run it and refuse a committed file that differs.
//
//	go run ./notices
//
// It needs the Go toolchain ci.yml pins (GO_VERSION) and reads module
// sources through the go command, which fetches them from the module proxy
// when they are not in the module cache. It refuses: another toolchain, a
// module notices/licenses.txt does not name or one it names that is no
// longer compiled in, a module with no licence file, and a licence that is
// a template with no copyright holder unless licenses.txt says so.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

const (
	output     = "THIRD-PARTY-NOTICES.txt"
	table      = "notices/licenses.txt"
	mainModule = "github.com/tezra-io/fermix-sip"
	command    = "./cmd/fermix-sip"
)

// targets are the release's four, as GOOS/GOARCH.
var targets = [][2]string{{"darwin", "arm64"}, {"darwin", "amd64"}, {"linux", "arm64"}, {"linux", "amd64"}}

var licenceFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)([.-].*)?$`)

type module struct {
	path, version, dir string
	licence            string
	standardText       bool
	files              []string // relative to dir
	sum                string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run() error {
	if err := atRepoRoot(); err != nil {
		return err
	}
	goVersion, err := pinnedGo()
	if err != nil {
		return err
	}
	if runtime.Version() != "go"+goVersion {
		return fmt.Errorf("ci.yml pins Go %s; this is %s", goVersion, runtime.Version())
	}
	goLicence, err := os.ReadFile(fmt.Sprintf("notices/go-%s-LICENSE", goVersion))
	if err != nil {
		return fmt.Errorf("vendor the Go %s LICENSE and PATENTS as notices/go-%s-*: %w", goVersion, goVersion, err)
	}
	goPatents, err := os.ReadFile(fmt.Sprintf("notices/go-%s-PATENTS", goVersion))
	if err != nil {
		return err
	}
	mods, err := compiledModules()
	if err != nil {
		return err
	}
	if err := applyTable(mods); err != nil {
		return err
	}
	sums, err := goSums()
	if err != nil {
		return err
	}
	for _, m := range mods {
		if err := m.locate(sums); err != nil {
			return err
		}
	}
	own, err := os.ReadFile("LICENSE")
	if err != nil {
		return err
	}
	text, err := render(goVersion, own, goLicence, goPatents, sortedModules(mods))
	if err != nil {
		return err
	}
	return os.WriteFile(output, text, 0o644)
}

func atRepoRoot() error {
	b, err := os.ReadFile("go.mod")
	if err != nil || !bytes.HasPrefix(b, []byte("module "+mainModule+"\n")) {
		return errors.New("run from the fermix-sip checkout's root")
	}
	return nil
}

func pinnedGo() (string, error) {
	b, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		return "", err
	}
	m := regexp.MustCompile(`(?m)^  GO_VERSION: "([0-9.]+)"$`).FindSubmatch(b)
	if m == nil {
		return "", errors.New("ci.yml's env pins no GO_VERSION")
	}
	return string(m[1]), nil
}

func goCmd(env []string, args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %v: %s", strings.Join(args, " "), err, stderr.String())
	}
	return out, nil
}

// compiledModules is the union, over the four targets, of the modules the
// helper's command compiles in, the main module left out.
func compiledModules() (map[string]*module, error) {
	mods := map[string]*module{}
	for _, t := range targets {
		out, err := goCmd([]string{"GOOS=" + t[0], "GOARCH=" + t[1], "CGO_ENABLED=0"},
			"list", "-deps", "-f", "{{with .Module}}{{.Path}} {{.Version}}{{end}}", command)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || f[0] == mainModule {
				continue
			}
			if len(f) != 2 {
				return nil, fmt.Errorf("unexpected go list line %q", line)
			}
			if prev, ok := mods[f[0]]; ok && prev.version != f[1] {
				return nil, fmt.Errorf("%s at %s and %s on different targets", f[0], prev.version, f[1])
			}
			mods[f[0]] = &module{path: f[0], version: f[1]}
		}
	}
	return mods, nil
}

func applyTable(mods map[string]*module) error {
	b, err := os.ReadFile(table)
	if err != nil {
		return err
	}
	named := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := regexp.MustCompile(`\s{2,}`).Split(line, -1)
		if len(f) < 2 || len(f) > 3 {
			return fmt.Errorf("%s: bad line %q", table, line)
		}
		m, ok := mods[f[0]]
		if !ok {
			return fmt.Errorf("%s names %s, which no target compiles in any more; drop its line", table, f[0])
		}
		m.licence = f[1]
		if len(f) == 3 {
			if f[2] != "standard-text" {
				return fmt.Errorf("%s: unknown flag %q", table, f[2])
			}
			m.standardText = true
		}
		named[f[0]] = true
	}
	var missing []string
	for path := range mods {
		if !named[path] {
			missing = append(missing, path)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("read the licence files of %s and add them to %s", strings.Join(missing, ", "), table)
	}
	return nil
}

func goSums() (map[string]string, error) {
	b, err := os.ReadFile("go.sum")
	if err != nil {
		return nil, err
	}
	sums := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 {
			sums[f[0]+" "+f[1]] = f[2]
		}
	}
	return sums, nil
}

var placeholder = regexp.MustCompile(`<year>|<copyright holders>|<owner>`)

// locate finds the module's source and its licence files, and holds them to
// the table.
func (m *module) locate(sums map[string]string) error {
	out, err := goCmd(nil, "mod", "download", "-json", m.path+"@"+m.version)
	if err != nil {
		return err
	}
	dir := regexp.MustCompile(`"Dir": "([^"]+)"`).FindSubmatch(out)
	if dir == nil {
		return fmt.Errorf("no source for %s@%s", m.path, m.version)
	}
	m.dir = string(dir[1])
	m.sum = sums[m.path+" "+m.version]
	if m.sum == "" {
		return fmt.Errorf("go.sum has no hash for %s@%s", m.path, m.version)
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return err
	}
	rootTemplate := false
	for _, e := range entries {
		switch {
		case !e.IsDir() && licenceFile.MatchString(e.Name()):
			m.files = append(m.files, e.Name())
			text, err := os.ReadFile(filepath.Join(m.dir, e.Name()))
			if err != nil {
				return err
			}
			if strings.HasPrefix(strings.ToUpper(e.Name()), "LICEN") && placeholder.Match(text) {
				rootTemplate = true
			}
		case e.IsDir() && e.Name() == "LICENSES":
			sub, err := os.ReadDir(filepath.Join(m.dir, e.Name()))
			if err != nil {
				return err
			}
			for _, s := range sub {
				if !s.IsDir() {
					m.files = append(m.files, "LICENSES/"+s.Name())
				}
			}
		}
	}
	if len(m.files) == 0 {
		return fmt.Errorf("%s@%s ships no licence file", m.path, m.version)
	}
	sort.Strings(m.files)
	if rootTemplate != m.standardText {
		if rootTemplate {
			return fmt.Errorf("%s's licence names no copyright holder; mark it standard-text in %s once read", m.path, table)
		}
		return fmt.Errorf("%s's licence names its holder now; drop standard-text in %s", m.path, table)
	}
	return nil
}

func sortedModules(mods map[string]*module) []*module {
	out := make([]*module, 0, len(mods))
	for _, m := range mods {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

func repository(path string) string {
	if rest, ok := strings.CutPrefix(path, "golang.org/x/"); ok {
		return "https://go.googlesource.com/" + rest
	}
	parts := strings.Split(path, "/")
	if len(parts) >= 3 && parts[0] == "github.com" {
		return "https://github.com/" + parts[1] + "/" + parts[2]
	}
	return "https://" + path
}

const rule = "================================================================================"

func render(goVersion string, own, goLicence, goPatents []byte, mods []*module) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "THIRD-PARTY NOTICES\n\n")
	fmt.Fprintf(&b, "fermix-sip is licensed under the MIT License, below. Its four release binaries\n")
	fmt.Fprintf(&b, "(macos-aarch64, macos-x86_64, linux-aarch64, linux-x86_64) are built with Go\n")
	fmt.Fprintf(&b, "%s, which compiles the Go standard library and runtime into each of them, and\n", goVersion)
	fmt.Fprintf(&b, "compile in the %d Go modules listed below, the same ones on all four targets.\n", len(mods))
	fmt.Fprintf(&b, "This file is generated by notices/main.go; do not edit it by hand.\n\n")
	section(&b, "fermix-sip", own)
	fmt.Fprintf(&b, "%s\nThe Go standard library and runtime, Go %s (BSD-3-Clause)\nhttps://go.dev\n%s\n\n", rule, goVersion, rule)
	fmt.Fprintf(&b, "--- LICENSE ---\n%s\n--- PATENTS ---\n%s\n", ensureNewline(goLicence), ensureNewline(goPatents))
	fmt.Fprintf(&b, "%s\nModules\n%s\n\n", rule, rule)
	for _, m := range mods {
		fmt.Fprintf(&b, "%-36s %-38s %s\n", m.path, m.version, m.licence)
	}
	b.WriteString("\n")
	for _, m := range mods {
		fmt.Fprintf(&b, "%s\n%s %s (%s)\n%s\n", rule, m.path, m.version, m.licence, repository(m.path))
		fmt.Fprintf(&b, "Module source: https://proxy.golang.org/%s/@v/%s.zip (go.sum %s)\n", escapePath(m.path), m.version, m.sum)
		if strings.Contains(m.licence, "MPL-2.0") {
			fmt.Fprintf(&b, "The binaries carry this module unmodified. Under MPL-2.0 section 3.2(a) its\n")
			fmt.Fprintf(&b, "Source Code Form is that module source, at the version and checksum named here.\n")
		}
		if m.standardText {
			fmt.Fprintf(&b, "The module's licence file is the licence's template and names no copyright\n")
			fmt.Fprintf(&b, "holder; the holders are the authors of the repository above.\n")
		}
		fmt.Fprintf(&b, "%s\n\n", rule)
		for _, f := range m.files {
			text, err := os.ReadFile(filepath.Join(m.dir, f))
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "--- %s ---\n%s\n", f, ensureNewline(text))
		}
	}
	return b.Bytes(), nil
}

func section(b *bytes.Buffer, title string, text []byte) {
	fmt.Fprintf(b, "%s\n%s\n%s\n\n%s\n", rule, title, rule, ensureNewline(text))
}

func ensureNewline(b []byte) string {
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return s
}

// escapePath is the module proxy's case encoding: an upper-case letter is
// "!" and its lower case.
func escapePath(path string) string {
	var b strings.Builder
	for _, r := range path {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + 'a' - 'A')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
