package updater

import (
	"bufio"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/mod/semver"
)

// presignedTable lists every manifest published before signing began, by
// the sha256 of its bytes. Those manifests have no bundle and never will, so
// an unsigned one is accepted only if it is byte for byte the manifest
// published then: a dist compromise can't rewrite an old version's manifest
// to name another archive.
//
//go:embed presigned.txt
var presignedTable string

// presigned maps product -> version -> manifest sha256 (hex).
var presigned = parsePresigned(presignedTable)

func parsePresigned(table string) map[string]map[string]string {
	out := map[string]map[string]string{}
	s := bufio.NewScanner(strings.NewReader(table))
	for n := 1; s.Scan(); n++ {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 || !semver.IsValid(f[1]) || len(f[2]) != 64 {
			panic(fmt.Sprintf("updater: presigned.txt line %d is malformed: %q", n, line))
		}
		if out[f[0]] == nil {
			out[f[0]] = map[string]string{}
		}
		out[f[0]][f[1]] = f[2]
	}
	return out
}

// predatesSigning reports whether manifest, fetched unsigned from distPath
// below p's dist directory, is the manifest p published for that version
// before its manifests were signed. Only <version>/manifest.json of a
// version below SignedSince can be, and only with the recorded bytes.
func (p Product) predatesSigning(distPath string, manifest []byte) bool {
	if p.SignedSince == "" {
		return false
	}
	version, file, ok := strings.Cut(distPath, "/")
	if !ok || file != "manifest.json" || !semver.IsValid(version) || semver.Compare(version, p.SignedSince) >= 0 {
		return false
	}
	want, ok := presigned[p.Name][version]
	if !ok {
		return false
	}
	got := sha256.Sum256(manifest)
	return hex.EncodeToString(got[:]) == want
}
