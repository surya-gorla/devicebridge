// Package runtimehost composes the existing authorization, enrollment, TLS
// relay, MCP and durable outcomes for an operator-configured private service.
// It has no fake identity provider or public-listener mode.
package runtimehost

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/surya-gorla/devicebridge/internal/operationlog"
)

var (
	ErrConfig         = errors.New("runtime configuration rejected")
	ErrState          = errors.New("runtime state unavailable; explicit provisioning or reviewed recovery required")
	ErrProvider       = errors.New("identity provider unavailable or configuration rejected")
	ErrServe          = errors.New("private runtime could not start or stopped unexpectedly")
	namePattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	secretNamePattern = regexp.MustCompile(`^DEVICEBRIDGE_[A-Z0-9_]{1,48}$`)
)

type TLSConfig struct {
	CertificateFile string `json:"certificate_file"`
	PrivateKeyFile  string `json:"private_key_file"`
	RootsFile       string `json:"roots_file"`
}

type ProviderConfig struct {
	Issuer            string `json:"issuer"`
	TokenMode         string `json:"token_mode"`
	JWKSURL           string `json:"jwks_url,omitempty"`
	IntrospectionURL  string `json:"introspection_url"`
	ClientID          string `json:"client_id"`
	SecretEnvironment string `json:"secret_environment"`
	RootsFile         string `json:"roots_file,omitempty"`
}

// Config is trusted operator input. Identity and workspace values in requests
// can never replace these fields. Secrets are supplied by the launching process
// through a named environment variable, never embedded here or in CLI flags.
type Config struct {
	Schema         int            `json:"schema"`
	Profile        string         `json:"profile"`
	Name           string         `json:"name"`
	Listen         string         `json:"listen"`
	StateDirectory string         `json:"state_directory"`
	WorkspaceID    string         `json:"workspace_id"`
	MaxOperations  int            `json:"max_operations"`
	TLS            TLSConfig      `json:"tls"`
	Provider       ProviderConfig `json:"provider"`
}

func (c Config) ResourceID() string     { return "https://" + c.Listen + "/mcp" }
func (c Config) DeviceEndpoint() string { return "wss://" + c.Listen + "/paired/connect" }

func canonicalPath(value string) bool {
	return len(value) > 1 && len(value) <= 4096 && filepath.IsAbs(value) &&
		filepath.Clean(value) == value && utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n\t")
}

func httpsURL(raw string, endpoint bool) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && len(raw) <= 2048 && u.Scheme == "https" && u.Hostname() != "" &&
		u.User == nil && u.Opaque == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && u.RawFragment == "" && u.String() == raw &&
		!strings.ContainsAny(raw, "\x00\r\n\t ") && (!endpoint || u.Path != "")
}

func loopbackListen(address string) bool {
	host, port, err := net.SplitHostPort(address)
	ip, ipErr := netip.ParseAddr(host)
	number, portErr := strconv.Atoi(port)
	return err == nil && ipErr == nil && ip.IsLoopback() && ip.Zone() == "" && !ip.Is4In6() && ip.String() == host &&
		portErr == nil && number >= 1 && number <= 65535 && strconv.Itoa(number) == port && net.JoinHostPort(host, port) == address
}

func (c Config) Validate() error {
	issuer, issuerOK := httpsURL(c.Provider.Issuer, false)
	introspection, introspectionOK := httpsURL(c.Provider.IntrospectionURL, true)
	if !loopbackListen(c.Listen) ||
		c.Schema != 1 || c.Profile != "private-loopback" || !namePattern.MatchString(c.Name) || !namePattern.MatchString(c.WorkspaceID) ||
		!canonicalPath(c.StateDirectory) || filepath.Dir(c.StateDirectory) == c.StateDirectory ||
		c.MaxOperations < 1 || c.MaxOperations > operationlog.MaxRecords ||
		!canonicalPath(c.TLS.CertificateFile) || !canonicalPath(c.TLS.PrivateKeyFile) || !canonicalPath(c.TLS.RootsFile) ||
		!issuerOK || !introspectionOK || issuer.Host != introspection.Host ||
		!secretNamePattern.MatchString(c.Provider.SecretEnvironment) || len(c.Provider.ClientID) < 1 || len(c.Provider.ClientID) > 128 ||
		strings.ContainsAny(c.Provider.ClientID, "\x00\r\n\t ") {
		return ErrConfig
	}
	if c.Provider.RootsFile != "" && !canonicalPath(c.Provider.RootsFile) {
		return ErrConfig
	}
	switch c.Provider.TokenMode {
	case "opaque":
		if c.Provider.JWKSURL != "" {
			return ErrConfig
		}
	case "jwt":
		jwks, ok := httpsURL(c.Provider.JWKSURL, true)
		if !ok || jwks.Host != issuer.Host {
			return ErrConfig
		}
	default:
		return ErrConfig
	}
	return nil
}

// decodeStrict rejects ambiguous duplicate keys (including case variants),
// unknown fields, multiple documents, invalid UTF-8 and excessive nesting.
func decodeStrict(data []byte, target any) error {
	if len(data) == 0 || len(data) > 16<<10 || !utf8.Valid(data) {
		return ErrConfig
	}
	d := json.NewDecoder(bytes.NewReader(data))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 8 {
			return ErrConfig
		}
		token, err := d.Token()
		if err != nil {
			return ErrConfig
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if delim != '{' && delim != '[' {
			return ErrConfig
		}
		seen := map[string]bool{}
		for d.More() {
			if delim == '{' {
				t, err := d.Token()
				if err != nil {
					return ErrConfig
				}
				key, ok := t.(string)
				key = strings.ToLower(key)
				if !ok || seen[key] {
					return ErrConfig
				}
				seen[key] = true
			}
			if err := walk(depth + 1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if err := walk(0); err != nil {
		return ErrConfig
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrConfig
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return ErrConfig
	}
	return nil
}

// readRegular reads only a bounded regular, non-symlink leaf through a stable
// root, then compares the opened object with the checked leaf. It never echoes
// the filename or data in errors. Private directory policy is checked separately.
func readRegular(filename string, max int64) ([]byte, error) {
	if !canonicalPath(filename) {
		return nil, ErrConfig
	}
	root, err := os.OpenRoot(filepath.Dir(filename))
	if err != nil {
		return nil, ErrConfig
	}
	defer root.Close()
	name := filepath.Base(filename)
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > max {
		return nil, ErrConfig
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, ErrConfig
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		return nil, ErrConfig
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(data) == 0 || int64(len(data)) > max {
		return nil, ErrConfig
	}
	return data, nil
}

func LoadConfig(filename string) (Config, error) {
	var cfg Config
	data, err := readTrustedFile(filename, 16<<10)
	if err != nil || decodeStrict(data, &cfg) != nil || cfg.Validate() != nil {
		return Config{}, ErrConfig
	}
	return cfg, nil
}

func readTrustedFile(filename string, max int64) ([]byte, error) {
	if !canonicalPath(filename) {
		return nil, ErrConfig
	}
	return readPrivateFile(filename, max)
}

// InitializeConfigDirectory gives operators a separate private home for their
// configuration and TLS material. It creates no keys, credentials or accounts.
func InitializeConfigDirectory(directory string) error {
	if !canonicalPath(directory) {
		return ErrConfig
	}
	guard, err := privateDirectory(directory, true)
	if err != nil {
		return ErrState
	}
	return guard.Close()
}

func (c Config) binding() string {
	data, _ := json.Marshal(c)
	hash := sha256.Sum256(append([]byte("devicebridge-private-runtime-v1\x00"), data...))
	return hex.EncodeToString(hash[:])
}
