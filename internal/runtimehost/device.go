package runtimehost

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/pairedlink"
	"github.com/surya-gorla/devicebridge/internal/statefile"
)

var ErrDevice = errors.New("private device configuration, identity or permission state unavailable")
var devicePattern = regexp.MustCompile(`^dev_[a-f0-9]{32}$`)

// DeviceConfig is local trusted configuration. EnrollmentFile is the private
// receipt returned by authenticated owner enrollment/reconciliation; its full
// account and public-key fields must match. No remote request selects a root,
// owner key, replay file, identity or broker destination.
type DeviceConfig struct {
	Schema              int    `json:"schema"`
	Profile             string `json:"profile"`
	ResourceID          string `json:"resource_id"`
	RootsFile           string `json:"roots_file"`
	EnrollmentFile      string `json:"enrollment_file"`
	Tenant              string `json:"tenant"`
	Owner               string `json:"owner"`
	DeviceID            string `json:"device_id"`
	LocalKeyID          string `json:"local_key_id"`
	DeviceKeyDirectory  string `json:"device_key_directory"`
	DevicePublicKey     string `json:"device_public_key"`
	OwnerPublicKey      string `json:"owner_public_key"`
	WorkspaceID         string `json:"workspace_id"`
	WorkspaceDirectory  string `json:"workspace_directory"`
	PermissionDirectory string `json:"permission_directory"`
}

type enrollmentRecord struct {
	DeviceID    string `json:"device_id"`
	Tenant      string `json:"tenant"`
	Owner       string `json:"owner"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

func pinnedPublic(value string) (ed25519.PublicKey, error) {
	data, err := hex.DecodeString(value)
	if err != nil || len(data) != ed25519.PublicKeySize || hex.EncodeToString(data) != value {
		return nil, ErrDevice
	}
	return ed25519.PublicKey(data), nil
}

func (c DeviceConfig) identity() opauth.Identity {
	return opauth.Identity{Tenant: c.Tenant, Owner: c.Owner, Device: c.DeviceID, Workspace: c.WorkspaceID}
}

func (c DeviceConfig) Validate() error {
	u, ok := httpsURL(c.ResourceID, true)
	if !ok || u.Path != "/mcp" {
		return ErrDevice
	}
	if c.Schema != 1 || c.Profile != "private-disposable-device" || !loopbackListen(u.Host) || !canonicalPath(c.RootsFile) || !canonicalPath(c.PermissionDirectory) ||
		filepath.Dir(c.PermissionDirectory) == c.PermissionDirectory || !c.identity().Valid() || !devicePattern.MatchString(c.DeviceID) || !namePattern.MatchString(c.LocalKeyID) ||
		!canonicalPath(c.EnrollmentFile) || !canonicalPath(c.DeviceKeyDirectory) || !canonicalPath(c.WorkspaceDirectory) ||
		c.PermissionDirectory == c.DeviceKeyDirectory {
		return ErrDevice
	}
	if _, err := pinnedPublic(c.DevicePublicKey); err != nil {
		return err
	}
	if _, err := pinnedPublic(c.OwnerPublicKey); err != nil || c.OwnerPublicKey == c.DevicePublicKey {
		return ErrDevice
	}
	return nil
}

func LoadDeviceConfig(filename string) (DeviceConfig, error) {
	var cfg DeviceConfig
	data, err := readTrustedFile(filename, 16<<10)
	if err != nil || decodeStrict(data, &cfg) != nil || cfg.Validate() != nil {
		return DeviceConfig{}, ErrDevice
	}
	return cfg, nil
}

func (c DeviceConfig) binding() string {
	data, _ := json.Marshal(c)
	hash := sha256.Sum256(append([]byte("devicebridge-private-device-v1\x00"), data...))
	return hex.EncodeToString(hash[:])
}

func (c DeviceConfig) checkLocalBindings() error {
	if c.Validate() != nil {
		return ErrDevice
	}
	data, err := readTrustedFile(c.EnrollmentFile, 8<<10)
	var enrolled enrollmentRecord
	if err != nil || decodeStrict(data, &enrolled) != nil || enrolled.DeviceID != c.DeviceID || enrolled.Tenant != c.Tenant || enrolled.Owner != c.Owner || enrolled.PublicKey != c.DevicePublicKey {
		return ErrDevice
	}
	pub, _ := pinnedPublic(c.DevicePublicKey)
	digest := sha256.Sum256(pub)
	if enrolled.Fingerprint != strings.ToUpper(hex.EncodeToString(digest[:8])) {
		return ErrDevice
	}
	identity, err := demodevice.DemoIdentityForDevice(c.WorkspaceDirectory, c.Tenant, c.Owner, c.DeviceID)
	if err != nil || identity != c.identity() {
		return ErrDevice
	}
	return nil
}

func (c DeviceConfig) deviceKey() (*keycustody.Handle, error) {
	public, err := pinnedPublic(c.DevicePublicKey)
	if err != nil {
		return nil, ErrDevice
	}
	handle, err := keycustody.Open(c.DeviceKeyDirectory, keycustody.Binding{Tenant: c.Tenant, Owner: c.Owner, LocalID: c.LocalKeyID, Purpose: keycustody.DeviceIdentity}, public)
	if err != nil {
		return nil, ErrDevice
	}
	return handle, nil
}

// InitializeDeviceState is explicit, separate from enrollment and ordinary
// execution. The CLI additionally requires an exact acknowledgement. It binds
// a fresh durable permission directory to the existing protected device key,
// authenticated enrollment receipt and selected owner public key/workspace.
func InitializeDeviceState(cfg DeviceConfig) error {
	if cfg.checkLocalBindings() != nil {
		return ErrDevice
	}
	key, err := cfg.deviceKey()
	if err != nil {
		return ErrDevice
	}
	defer key.Close()
	guard, err := privateDirectory(cfg.PermissionDirectory, true)
	if err != nil {
		return ErrDevice
	}
	defer guard.Close()
	public, _ := pinnedPublic(cfg.OwnerPublicKey)
	store, err := opauth.OpenBoltReplayStore(filepath.Join(cfg.PermissionDirectory, "permissions.db"), public, cfg.identity(), statefile.Options{RequirePrivateCustody: true})
	if err != nil {
		return ErrDevice
	}
	if store.Close() != nil {
		return ErrDevice
	}
	data, _ := json.Marshal(stateMarker{Schema: 1, Binding: cfg.binding()})
	if writePrivateFile(filepath.Join(cfg.PermissionDirectory, "device.json"), data) != nil {
		return ErrDevice
	}
	return nil
}

func checkDeviceMarker(cfg DeviceConfig) error {
	data, err := readTrustedFile(filepath.Join(cfg.PermissionDirectory, "device.json"), 1024)
	var marker stateMarker
	if err != nil || decodeStrict(data, &marker) != nil || marker.Schema != 1 || marker.Binding != cfg.binding() {
		return ErrDevice
	}
	return nil
}

// RunDevice opens only existing protected identity and durable permission
// state. It uses the reviewed TLS runner, including readiness, one-use grants,
// bounded reconnect and no operation replay. The marked disposable workspace
// boundary remains explicit; this is not a general filesystem/shell service.
func RunDevice(ctx context.Context, cfg DeviceConfig) error {
	if ctx == nil {
		return ErrDevice
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cfg.checkLocalBindings() != nil || checkDeviceMarker(cfg) != nil {
		return ErrDevice
	}
	guard, err := privateDirectory(cfg.PermissionDirectory, false)
	if err != nil {
		return ErrDevice
	}
	defer guard.Close()
	key, err := cfg.deviceKey()
	if err != nil {
		return ErrDevice
	}
	defer key.Close()
	public, _ := pinnedPublic(cfg.OwnerPublicKey)
	store, err := opauth.OpenExistingBoltReplayStore(filepath.Join(cfg.PermissionDirectory, "permissions.db"), public, cfg.identity(), statefile.Options{RequirePrivateCustody: true})
	if err != nil {
		return ErrDevice
	}
	defer store.Close()
	verifier, err := opauth.NewDurableVerifier(public, cfg.identity(), nil, store)
	if err != nil {
		return ErrDevice
	}
	roots, err := loadRoots(cfg.RootsFile)
	if err != nil {
		return ErrDevice
	}
	resource, _ := httpsURL(cfg.ResourceID, true)
	child, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	watchDone := make(chan struct{})
	defer func() { close(done); <-watchDone }()
	var failed atomic.Bool
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-child.Done():
				return
			case <-ticker.C:
				if checkDeviceMarker(cfg) != nil || cfg.checkLocalBindings() != nil {
					failed.Store(true)
					stop()
					return
				}
			}
		}
	}()
	err = pairedlink.RunSyntheticDeviceTLSWithKey(child, pairedlink.TLSClientConfig{Endpoint: "wss://" + resource.Host + "/paired/connect", RootCAs: roots}, cfg.DeviceID, cfg.WorkspaceDirectory, cfg.Tenant, cfg.Owner, key, verifier)
	if failed.Load() {
		return ErrDevice
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return ErrDevice
	}
	return nil
}
