package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestModulePathAllowsGoInstall(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	const want = "module github.com/termworks/besa\n"
	if !strings.HasPrefix(string(data), want) {
		t.Fatalf("go.mod must start with %q", strings.TrimSuffix(want, "\n"))
	}
}

func TestPackagingDocsCoverFlags(t *testing.T) {
	rootSrc, err := os.ReadFile("root.go")
	if err != nil {
		t.Fatal(err)
	}
	serveSrc, err := os.ReadFile("serve.go")
	if err != nil {
		t.Fatal(err)
	}
	flags := flagsDeclaredIn(string(rootSrc) + "\n" + string(serveSrc))
	if len(flags) == 0 {
		t.Fatal("parsed no flags from root.go / serve.go")
	}

	root := filepath.Join("..", "..")
	files := map[string]func(body, name string) bool{
		filepath.Join(root, "packaging/besa.1"):                manCoversFlag,
		filepath.Join(root, "packaging/completions/besa.bash"): bashCoversFlag,
		filepath.Join(root, "packaging/completions/_besa"):     zshCoversFlag,
		filepath.Join(root, "packaging/completions/besa.fish"): fishCoversFlag,
	}
	for path, covers := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		body := string(data)
		for _, fl := range flags {
			if !covers(body, fl) {
				t.Errorf("%s: missing -%s", path, fl)
			}
		}
		for _, action := range append(credentialActionNames(), credentialAliasNames()...) {
			if !strings.Contains(body, action) {
				t.Errorf("%s: missing credential action %q", path, action)
			}
		}
		for _, group := range []string{"password", "passkey", "serve", "sync"} {
			if !strings.Contains(body, group) {
				t.Errorf("%s: missing top-level command %q", path, group)
			}
		}
	}
}

var (
	flagNoVar = regexp.MustCompile(`(?:flag|fs)\.(?:Bool|String|Int|Duration)\("([a-z0-9-]+)"`)
	flagVar   = regexp.MustCompile(`(?:flag|fs)\.(?:Bool|String|Int|Duration)Var\([^,]+,\s*"([a-z0-9-]+)"`)
)

func flagsDeclaredIn(src string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(matches [][]string) {
		for _, m := range matches {
			if !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	add(flagNoVar.FindAllStringSubmatch(src, -1))
	add(flagVar.FindAllStringSubmatch(src, -1))
	return out
}

func manCoversFlag(body, name string) bool {
	re := regexp.MustCompile(`(?m)^\.TP\n\.BI? \\-` + regexp.QuoteMeta(name) + `(?:\s|$)`)
	return re.MatchString(body)
}

func bashCoversFlag(body, name string) bool {
	m := regexp.MustCompile(`(?s)local opts="([^"]*)"`).FindStringSubmatch(body)
	if m == nil {
		return false
	}
	for _, w := range strings.Fields(m[1]) {
		if w == "-"+name || strings.HasPrefix(w, "-"+name+"=") {
			return true
		}
	}
	return false
}

func zshCoversFlag(body, name string) bool {
	return strings.Contains(body, "'-"+name+"[") || strings.Contains(body, "'-"+name+"=")
}

func fishCoversFlag(body, name string) bool {
	re := regexp.MustCompile(`-o ` + regexp.QuoteMeta(name) + `(?:\s|$)`)
	return re.MatchString(body)
}
