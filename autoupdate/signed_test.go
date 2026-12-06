package autoupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/inference-sh/goutils/updater"
)

func quietWarnings(t *testing.T) *int {
	n := 0
	prev := updater.Warnf
	updater.Warnf = func(string, ...any) { n++ }
	t.Cleanup(func() { updater.Warnf = prev })
	return &n
}

func requireCLISignature(t *testing.T) {
	prev := updater.Products["cli"]
	p := prev
	p.Required = true
	updater.Products["cli"] = p
	t.Cleanup(func() { updater.Products["cli"] = prev })
}

// The finding this guards: whoever controls the manifest's host chose the
// binary, since the manifest carried both the URL and the digest. A
// manifest whose bundle does not verify is refused before anything is
// downloaded.
func TestCheckAndReexecRefusesManifestWithBadBundle(t *testing.T) {
	evil := []byte("not the release")
	evilSum := sha256.Sum256(evil)
	downloaded := false

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	manifest, _ := json.Marshal(map[string]any{
		"product": "cli",
		"version": "v1.1.0",
		"builds":  map[string]any{"linux-amd64": map[string]string{"url": srv.URL + "/evil.tar.gz", "sha256": hex.EncodeToString(evilSum[:])}},
	})
	mux.HandleFunc("/cli/manifest.json", func(w http.ResponseWriter, _ *http.Request) { w.Write(manifest) })
	mux.HandleFunc("/cli/manifest.json"+updater.BundleSuffix, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("{}")) })
	mux.HandleFunc("/evil.tar.gz", func(w http.ResponseWriter, _ *http.Request) { downloaded = true; w.Write(evil) })

	self := writeSelf(t, t.TempDir())
	cfg := planConfig(srv.URL+"/cli/manifest.json", "v1.0.0", self)
	cfg.StateDir = t.TempDir()
	cfg.execFn = func(string, []string) error { t.Fatal("re-exec after a refused manifest"); return nil }

	if _, err := CheckAndReexec(t.Context(), cfg); !errors.Is(err, updater.ErrBadSignature) {
		t.Fatalf("err = %v, want ErrBadSignature", err)
	}
	if _, err := Prepare(cfg); !errors.Is(err, updater.ErrBadSignature) {
		t.Fatalf("Prepare err = %v, want ErrBadSignature", err)
	}
	if downloaded {
		t.Fatal("downloaded the archive a refused manifest named")
	}
	if b, _ := os.ReadFile(self); string(b) != "old" {
		t.Fatalf("binary is %q, want it untouched", b)
	}
}

// Aikido 796582132: the channel head (cli/manifest.json) with no bundle is
// refused before anything is downloaded; whoever controls dist can no
// longer drop the bundle and name any archive.
func TestUnsignedChannelManifestIsRefused(t *testing.T) {
	quietWarnings(t)
	url := releaseServerAt(t, "/cli/manifest.json", "v1.1.0", []byte("new"))
	self := writeSelf(t, t.TempDir())
	if _, err := Prepare(planConfig(url, "v1.0.0", self)); !errors.Is(err, updater.ErrUnsigned) {
		t.Fatalf("Prepare err = %v, want ErrUnsigned", err)
	}
	if b, _ := os.ReadFile(self); string(b) != "old" {
		t.Fatalf("binary is %q, want it untouched", b)
	}
}

// An old version's own manifest with no bundle installs only if it is the
// manifest published for that version before signing began (the frozen
// table in updater). One a compromised dist wrote is refused before anything
// is downloaded. Acceptance of the recorded bytes is tested in updater.
func TestUnsignedPreSigningVersionMustBeTheRecordedManifest(t *testing.T) {
	quietWarnings(t)
	url := releaseServerAt(t, "/cli/v1.1.0/manifest.json", "v1.1.0", []byte("new"))
	self := writeSelf(t, t.TempDir())
	if _, err := Prepare(planConfig(url, "v1.0.0", self)); !errors.Is(err, updater.ErrUnsigned) {
		t.Fatalf("Prepare err = %v, want ErrUnsigned", err)
	}
	if b, _ := os.ReadFile(self); string(b) != "old" {
		t.Fatalf("binary is %q, want it untouched", b)
	}
}

// Once a product requires signatures, a cached download recorded from an
// unsigned manifest is not installed: the manifest is read again, and
// refused.
func TestRequiredIgnoresUnsignedCachedDownload(t *testing.T) {
	requireCLISignature(t)
	url := releaseServerAt(t, "/cli/manifest.json", "v1.1.0", []byte("new"))
	tmp := t.TempDir()
	self := writeSelf(t, tmp)
	cfg := planConfig(url, "v1.0.0", self)
	cfg.StateDir = t.TempDir()
	cfg.CheckInterval = time.Hour
	cfg.execFn = func(string, []string) error { t.Fatal("installed an unsigned cached download"); return nil }
	applyDefaults(&cfg)
	if err := writeState(stateFile(cfg), &state{
		LastCheck:   time.Now().Add(-time.Minute),
		LastVersion: "v1.1.0",
		DownloadURL: strings.TrimSuffix(url, "/cli/manifest.json") + "/belt.tar.gz",
		SHA256:      "00",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckAndReexec(t.Context(), cfg); !errors.Is(err, updater.ErrUnsigned) {
		t.Fatalf("err = %v, want ErrUnsigned from a fresh manifest read", err)
	}
}

// Every channel head ever published was signed, so dist can replay an old
// one. With Exact (engine update stable/canary, or an update the API
// pushes) a head older than the running version is refused; only a
// version's own manifest may take the binary back, and leaving a canary for
// the release line it came from stays allowed. Signatures are off here: the
// check is on the version, and a replayed head verifies anyway.
func TestPrepareExactRefusesAChannelHeadDowngrade(t *testing.T) {
	quietWarnings(t)
	prev := updater.Products["engine"]
	p := prev
	p.Required = false
	updater.Products["engine"] = p
	t.Cleanup(func() { updater.Products["engine"] = prev })

	for _, tc := range []struct {
		path, manifest, running string
		refused                 bool
	}{
		{"/engine/manifest.json", "v1.21.60", "v1.21.73", true},
		{"/engine/manifest.json", "v1.20.9", "v1.21.7-canary.1", true},
		{"/engine/channels/canary.json", "v1.21.70-canary.1", "v1.21.74-canary.3", true},
		{"/engine/manifest.json", "v1.21.6", "v1.21.7-canary.1", false},
		{"/engine/manifest.json", "v1.21.74", "v1.21.73", false},
		{"/engine/v1.21.60/manifest.json", "v1.21.60", "v1.21.73", false},
	} {
		t.Run(tc.path+" "+tc.running+"->"+tc.manifest, func(t *testing.T) {
			url := releaseServerAt(t, tc.path, tc.manifest, []byte("named"))
			self := writeSelf(t, t.TempDir())
			cfg := planConfig(url, tc.running, self)
			cfg.Exact = true
			plan, err := Prepare(cfg)
			if tc.refused {
				if !errors.Is(err, ErrDowngrade) {
					t.Fatalf("plan = %+v, err = %v; want ErrDowngrade", plan, err)
				}
				return
			}
			if err != nil || !plan.UpdateAvailable || plan.To != tc.manifest {
				t.Fatalf("plan = %+v, err = %v; want %s planned", plan, err, tc.manifest)
			}
		})
	}
}
