// Package demoowner is a disposable, local-only stand-in for a human owner's
// device approval. Its signing private key is created OUTSIDE the broker and
// outside the device's allowed file workspace, under OS temporary storage.
// It is deliberately not secure customer authentication or production pairing.
package demoowner

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

const (
	PrivateFile  = "owner-private.hex"
	PublicFile   = "owner-public.hex"
	ApprovalsDir = "approvals"
)

func CreateOwner() (string, error) {
	dir, err := os.MkdirTemp(os.TempDir(), "devicebridge-demo-owner-")
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) { _ = os.RemoveAll(dir); return "", err }
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PrivateFile), []byte(hex.EncodeToString(private)+"\n"), 0600); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PublicFile), []byte(hex.EncodeToString(pub)+"\n"), 0600); err != nil {
		return fail(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ApprovalsDir), 0700); err != nil {
		return fail(err)
	}
	return dir, nil
}

func validateOwnerDir(dir string) (string, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return "", errors.New("absolute temporary demo-owner directory required")
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	base, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil {
		return "", err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		!strings.HasPrefix(filepath.Base(resolved), "devicebridge-demo-owner-") {
		return "", errors.New("owner keys must reside in the disposable OS temp folder")
	}
	return resolved, nil
}
func readKey(dir, name string, expected int) ([]byte, error) {
	root, err := validateOwnerDir(dir)
	if err != nil {
		return nil, err
	}
	filePath := filepath.Join(root, name)
	fi, err := os.Lstat(filePath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("owner key file cannot be a symlink")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err = f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 2*int64(expected)+2 {
		return nil, errors.New("invalid demo owner key file")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(2*expected+3)))
	if err != nil {
		return nil, err
	}
	text := strings.TrimSuffix(string(data), "\n")
	key, err := hex.DecodeString(text)
	if err != nil || len(key) != expected {
		return nil, errors.New("invalid demo owner key data")
	}
	return key, nil
}

func ReadOwnerPublic(dir string) (ed25519.PublicKey, error) {
	key, err := readKey(dir, PublicFile, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(key), nil
}

func IssueGrant(ownerDir, fixture, operation, filename string) (string, error) {
	key, err := readKey(ownerDir, PrivateFile, ed25519.PrivateKeySize)
	if err != nil {
		return "", err
	}
	id, err := demodevice.DemoIdentity(fixture)
	if err != nil {
		return "", err
	}
	signer, err := opauth.NewSigner(ed25519.PrivateKey(key), id)
	if err != nil {
		return "", err
	}
	return signer.Issue(operation, filename, time.Now(), 30*time.Second)
}

// IssueToFile writes the short-lived one-use permission to a 0600 file, not
// a command-line argument or stdout. The CLI prints the FILE PATH only.
func IssueToFile(ownerDir, fixture, operation, filename string) (string, error) {
	token, err := IssueGrant(ownerDir, fixture, operation, filename)
	if err != nil {
		return "", err
	}
	dir, err := validateOwnerDir(ownerDir)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(filepath.Join(dir, ApprovalsDir), "grant-*.jwt")
	if err != nil {
		return "", err
	}
	filenameOnDisk := f.Name()
	if _, err := fmt.Fprintln(f, token); err != nil {
		f.Close()
		os.Remove(filenameOnDisk)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(filenameOnDisk)
		return "", err
	}
	return filenameOnDisk, nil
}

// ReadGrantFile refuses arbitrary local files: the token must reside in
// a named disposable approval file produced by IssueToFile.
func ReadGrantFile(filePath string) (string, error) {
	if !filepath.IsAbs(filePath) {
		return "", errors.New("absolute temporary approval path required")
	}
	approvalDir := filepath.Dir(filePath)
	ownerDir, err := validateOwnerDir(filepath.Dir(approvalDir))
	if err != nil {
		return "", err
	}
	expectedDir := filepath.Join(ownerDir, ApprovalsDir)
	if filepath.Clean(approvalDir) != expectedDir {
		return "", errors.New("approval is outside designated approval subdirectory")
	}
	base := filepath.Base(filePath)
	if !strings.HasPrefix(base, "grant-") || !strings.HasSuffix(base, ".jwt") {
		return "", errors.New("only synthetic grant files may be read")
	}
	root, err := os.OpenRoot(expectedDir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	info, err := root.Lstat(base)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 4097 {
		return "", errors.New("grant file must be a bounded regular file, not a symlink")
	}
	f, err := root.Open(base)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4098))
	if err != nil {
		return "", err
	}
	token := strings.TrimSuffix(string(data), "\n")
	if len(token) == 0 || len(token) > 4096 || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("malformed synthetic grant")
	}
	return token, nil
}
