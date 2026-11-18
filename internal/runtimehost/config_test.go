package runtimehost

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func configForTest(t *testing.T) Config {
	t.Helper()
	parent := t.TempDir()
	return Config{Schema: 1, Profile: "private-loopback", Name: "private-test", Listen: "127.0.0.1:37443", StateDirectory: filepath.Join(parent, "state"), WorkspaceID: "workspace-test", MaxOperations: 32,
		TLS:      TLSConfig{CertificateFile: filepath.Join(parent, "server.pem"), PrivateKeyFile: filepath.Join(parent, "server.key"), RootsFile: filepath.Join(parent, "roots.pem")},
		Provider: ProviderConfig{Issuer: "https://127.0.0.1:38443", TokenMode: "opaque", IntrospectionURL: "https://127.0.0.1:38443/introspect", ClientID: "private-runtime", SecretEnvironment: "DEVICEBRIDGE_TEST_PROVIDER_SECRET"}}
}

func TestRuntimeConfigurationRejectsAmbiguityAndAuthorityExpansion(t *testing.T) {
	valid := configForTest(t)
	if valid.Validate() != nil {
		t.Fatal("valid private profile rejected")
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Schema = 0 }, func(c *Config) { c.Profile = "production" },
		func(c *Config) { c.Listen = "0.0.0.0:443" }, func(c *Config) { c.Listen = "localhost:443" }, func(c *Config) { c.Listen = "127.0.0.1:0443" },
		func(c *Config) { c.Listen = "[::ffff:127.0.0.1]:443" }, func(c *Config) { c.Listen = "127.0.0.1:0" },
		func(c *Config) { c.StateDirectory = "relative" }, func(c *Config) { c.WorkspaceID = "../other" },
		func(c *Config) { c.MaxOperations = 1025 }, func(c *Config) { c.Provider.TokenMode = "auto" },
		func(c *Config) { c.Provider.Issuer = "http://identity.test" }, func(c *Config) { c.Provider.IntrospectionURL = "https://other.test/introspect" },
		func(c *Config) { c.Provider.JWKSURL = "https://127.0.0.1:38443/jwks" },
		func(c *Config) { c.Provider.TokenMode = "jwt"; c.Provider.JWKSURL = "" },
		func(c *Config) { c.Provider.SecretEnvironment = "HOME" }, func(c *Config) { c.Provider.Issuer += "?token=secret" },
	} {
		bad := valid
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("unsafe runtime configuration accepted")
		}
	}
	raw, _ := json.Marshal(valid)
	for _, data := range [][]byte{append(raw, raw...), []byte(strings.Replace(string(raw), `"schema":1`, `"schema":1,"schema":2`, 1)),
		[]byte(strings.Replace(string(raw), `"schema":1`, `"schema":1,"SCHEMA":2`, 1)),
		[]byte(strings.Replace(string(raw), `"schema":1`, `"schema":1,"owner_private_key":"forbidden"`, 1)),
		[]byte(strings.Repeat(" ", 16<<10+1)), {0xff}} {
		var cfg Config
		if decodeStrict(data, &cfg) == nil {
			t.Fatal("ambiguous configuration accepted")
		}
	}
}

func TestRuntimeExplicitInitializationNeverRepairsState(t *testing.T) {
	cfg := configForTest(t)
	if checkStateMarker(cfg) == nil {
		t.Fatal("missing marker accepted")
	}
	if _, err := os.Stat(cfg.StateDirectory); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only check created state")
	}
	if err := InitializeState(cfg); err != nil {
		t.Fatal(err)
	}
	if err := checkStateMarker(cfg); err != nil {
		t.Fatal(err)
	}
	if InitializeState(cfg) == nil {
		t.Fatal("existing state reset")
	}
	changed := cfg
	changed.WorkspaceID = "another-workspace"
	if checkStateMarker(changed) == nil {
		t.Fatal("changed trusted binding accepted")
	}
	marker := filepath.Join(cfg.StateDirectory, "runtime.json")
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if checkStateMarker(cfg) == nil || InitializeState(cfg) == nil {
		t.Fatal("deleted marker silently recreated")
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing marker restored")
	}
	partial := configForTest(t)
	guard, err := privateDirectory(partial.StateDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	guard.Close()
	if InitializeState(partial) == nil || checkStateMarker(partial) == nil {
		t.Fatal("partial provisioning repaired automatically")
	}
}

func TestTrustedConfigLeafRejectsHardlinksAndLoosePermissions(t *testing.T) {
	cfg := configForTest(t)
	dir := filepath.Join(t.TempDir(), "private-profile")
	if err := InitializeConfigDirectory(dir); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(cfg)
	name := filepath.Join(dir, "runtime.json")
	if err := writePrivateFile(name, data); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(name); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(filepath.Dir(dir), "alias.json")
	if err := os.Link(name, alias); err != nil {
		t.Fatal("hard-link control unavailable")
	}
	if _, err := LoadConfig(name); err == nil {
		t.Fatal("hard-linked config accepted")
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(name, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(name); err == nil {
			t.Fatal("broad config permissions accepted")
		}
	}
}
