package pairing

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sort"

	bolt "go.etcd.io/bbolt"
)

// Finish can only enroll the device after separate owner approval AND an
// Ed25519 proof over the server's enrollment challenge and secret.
func (c *Coordinator) Finish(deviceSecret string, signature []byte) (Device, error) {
	return c.finish(deviceSecret, signature, nil)
}

// FinishForAccount preserves account binding through the final device-key
// proof. The account comparison and enrollment mutation share one transaction.
func (c *Coordinator) FinishForAccount(principal VerifiedOwner, deviceSecret string, signature []byte) (Device, error) {
	if c == nil || !principal.HasScope("devices:manage", c.now()) {
		return Device{}, ErrDenied
	}
	owner := principal.Owner()
	return c.finish(deviceSecret, signature, &owner)
}

func (c *Coordinator) finish(deviceSecret string, signature []byte, expected *Owner) (Device, error) {
	var result Device
	if len(deviceSecret) != 64 || !validHex(deviceSecret) || len(signature) != ed25519.SignatureSize {
		return result, ErrDenied
	}
	now := c.now().UTC()
	err := c.db.Update(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		secretHash := hashString(deviceSecret)
		var row pending
		if err := decode(tx.Bucket(pendingBucket).Get(secretHash), &row); err != nil {
			// Missing/consumed secret is never silently reset.
			if errors.Is(err, ErrStorage) {
				return ErrDenied
			}
			return err
		}
		if now.Unix() >= row.Expires {
			return ErrExpired
		}
		if !row.Approved || !row.Owner.Valid() {
			return ErrPending
		}
		if expected != nil && (row.Owner != *expected || row.ExpectedOwner == nil || *row.ExpectedOwner != *expected) {
			return ErrDenied
		}
		pub := ed25519.PublicKey(row.PublicKey)
		if len(pub) != ed25519.PublicKeySize {
			return ErrStorage
		}
		proof := hashString(enrollmentDomain + deviceSecret + ":" + row.Challenge)
		if !ed25519.Verify(pub, proof, signature) {
			return ErrDenied
		}
		if tx.Bucket(knownKeysBucket).Get(hashString(hex.EncodeToString(pub))) != nil {
			return ErrConflict
		}
		active := 0
		dbDevices := tx.Bucket(devicesBucket)
		if err := dbDevices.ForEach(func(_, value []byte) error {
			var record Device
			if err := decode(value, &record); err != nil {
				return err
			}
			if record.Owner == row.Owner && !record.Revoked {
				active++
			}
			return nil
		}); err != nil {
			return err
		}
		if active >= MaxDevicesPerOwner {
			return ErrRateLimited
		}
		newID, err := randomSecret()
		if err != nil {
			return err
		}
		deviceID := "dev_" + newID[:32]
		if dbDevices.Get([]byte(deviceID)) != nil {
			return ErrConflict
		}
		result = Device{
			ID: deviceID, Name: row.Name, Owner: row.Owner,
			PublicKey:   append([]byte(nil), row.PublicKey...),
			Fingerprint: row.Fingerprint, EnrolledAt: now,
		}
		bytes, err := encode(result)
		if err != nil {
			return err
		}
		if err := dbDevices.Put([]byte(deviceID), bytes); err != nil {
			return err
		}
		if err := tx.Bucket(knownKeysBucket).Put(hashString(hex.EncodeToString(pub)), []byte(deviceID)); err != nil {
			return err
		}
		if err := tx.Bucket(pendingBucket).Delete(secretHash); err != nil {
			return err
		}
		codeKey, err := hex.DecodeString(row.CodeHash)
		if err != nil {
			return ErrStorage
		}
		return tx.Bucket(codesBucket).Delete(codeKey)
	})
	return result, err
}

func (c *Coordinator) listDevices(owner Owner) ([]Device, error) {
	if !owner.Valid() {
		return nil, ErrDenied
	}
	var devices []Device
	err := c.db.View(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		return tx.Bucket(devicesBucket).ForEach(func(_, v []byte) error {
			var row Device
			if err := decode(v, &row); err != nil {
				return err
			}
			if row.Owner == owner {
				devices = append(devices, row)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	return devices, nil
}

// EnrollmentForAccountKey reconciles a lost Finish response without creating a
// new key, pending enrollment or account identity. It discloses only the active
// record owned by this freshly verified manager and matching the entire key.
func (c *Coordinator) EnrollmentForAccountKey(principal VerifiedOwner, public ed25519.PublicKey) (Device, error) {
	var device Device
	if c == nil || !principal.HasScope("devices:manage", c.now()) || len(public) != ed25519.PublicKeySize {
		return device, ErrDenied
	}
	err := c.db.View(func(tx *bolt.Tx) error {
		id := tx.Bucket(knownKeysBucket).Get(hashString(hex.EncodeToString(public)))
		if id == nil {
			return ErrDenied
		}
		if err := decode(tx.Bucket(devicesBucket).Get(id), &device); err != nil {
			return err
		}
		if device.Owner != principal.Owner() || subtle.ConstantTimeCompare(device.PublicKey, public) != 1 {
			return ErrDenied
		}
		if device.Revoked {
			return ErrRevoked
		}
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	return device, nil
}

func (c *Coordinator) revoke(owner Owner, deviceID string) error {
	if !owner.Valid() || !validDeviceID(deviceID) {
		return ErrDenied
	}
	return c.db.Update(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		bucket := tx.Bucket(devicesBucket)
		var row Device
		if err := decode(bucket.Get([]byte(deviceID)), &row); err != nil {
			return ErrDenied
		}
		if row.Owner != owner {
			return ErrDenied
		}
		if row.Revoked {
			return ErrRevoked
		}
		row.Revoked = true
		encoded, err := encode(row)
		if err != nil {
			return err
		}
		if err := bucket.Put([]byte(deviceID), encoded); err != nil {
			return err
		}
		// Any outstanding handshake challenge is void immediately.
		return tx.Bucket(challengesBucket).Delete([]byte(deviceID))
	})
}

// StartConnectionChallenge does not authenticate the computer. The broker
// must require a valid one-use Ed25519 proof before attaching the device
// to an authenticated tenant's connection. For now this is a LOCAL test.
func (c *Coordinator) StartConnectionChallenge(deviceID string) (string, error) {
	if !validDeviceID(deviceID) {
		return "", ErrDenied
	}
	now := c.now().UTC()
	value, err := randomSecret()
	if err != nil {
		return "", err
	}
	err = c.db.Update(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		var row Device
		if err := decode(tx.Bucket(devicesBucket).Get([]byte(deviceID)), &row); err != nil {
			return ErrDenied
		}
		if row.Revoked {
			return ErrRevoked
		}
		existing := tx.Bucket(challengesBucket).Get([]byte(deviceID))
		if existing != nil {
			var prior connectionChallenge
			if err := decode(existing, &prior); err != nil {
				return err
			}
			if now.Unix() < prior.Expires {
				// A flood cannot silently replace a legitimate in-flight
				// proof on another connection. Reject until it is consumed
				// or naturally expires.
				return ErrConflict
			}
		}
		bytes, err := encode(connectionChallenge{Value: value, Expires: now.Add(ChallengeTTL).Unix()})
		if err != nil {
			return err
		}
		return tx.Bucket(challengesBucket).Put([]byte(deviceID), bytes)
	})
	return value, err
}

// VerifyConnectionProof consumes a one-use challenge, verifies the device
// private key, and returns the enrolled owner. A real broker must bind
// this result to the *same protected connection*; it cannot be used as a
// general-purpose bearer credential.
func (c *Coordinator) VerifyConnectionProof(deviceID, challenge string, signature []byte) (Device, error) {
	var device Device
	if !validDeviceID(deviceID) || len(challenge) != 64 || !validHex(challenge) ||
		len(signature) != ed25519.SignatureSize {
		return device, ErrDenied
	}
	now := c.now().UTC()
	var decision error
	err := c.db.Update(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		if err := decode(tx.Bucket(devicesBucket).Get([]byte(deviceID)), &device); err != nil {
			decision = ErrDenied
			return nil
		}
		if device.Revoked {
			decision = ErrRevoked
			return nil
		}
		bucket := tx.Bucket(challengesBucket)
		var record connectionChallenge
		if err := decode(bucket.Get([]byte(deviceID)), &record); err != nil {
			decision = ErrDenied
			return nil
		}
		if now.Unix() >= record.Expires {
			if err := bucket.Delete([]byte(deviceID)); err != nil {
				return err
			}
			decision = ErrExpired
			return nil
		}
		if subtle.ConstantTimeCompare([]byte(challenge), []byte(record.Value)) != 1 {
			decision = ErrDenied
			return nil
		}
		pub := ed25519.PublicKey(device.PublicKey)
		proof := hashString(connectionDomain + deviceID + ":" + challenge)
		if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, proof, signature) {
			record.Attempts++
			if record.Attempts >= 5 {
				if err := bucket.Delete([]byte(deviceID)); err != nil {
					return err
				}
			} else {
				encoded, err := encode(record)
				if err != nil {
					return err
				}
				if err := bucket.Put([]byte(deviceID), encoded); err != nil {
					return err
				}
			}
			decision = ErrDenied
			return nil
		}
		return bucket.Delete([]byte(deviceID))
	})
	if err != nil {
		return Device{}, err
	}
	if decision != nil {
		return Device{}, decision
	}
	return device, nil
}

// DeviceForOwner only returns a matching, nonrevoked record, to be called
// after separate authenticated human-account checks. Never trust the device
// to provide or override this tenant/owner identity.
func (c *Coordinator) deviceForOwner(owner Owner, deviceID string) (Device, error) {
	if !owner.Valid() || !validDeviceID(deviceID) {
		return Device{}, ErrDenied
	}
	var record Device
	err := c.db.View(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		if err := decode(tx.Bucket(devicesBucket).Get([]byte(deviceID)), &record); err != nil {
			return ErrDenied
		}
		if record.Revoked {
			return ErrRevoked
		}
		if record.Owner != owner {
			return ErrDenied
		}
		return nil
	})
	if err != nil {
		return Device{}, err
	}
	return record, nil
}

// ReadyState is for local test introspection only. It never exposes codes,
// secrets, private keys, or signed tokens.
func (c *Coordinator) ReadyState() (devices int, pending int, err error) {
	err = c.db.View(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		devices = tx.Bucket(devicesBucket).Stats().KeyN
		pending = tx.Bucket(pendingBucket).Stats().KeyN
		return nil
	})
	return
}

// IsDeviceActive is for an authenticated broker to check revocation during
// a LIVE session and immediately before any request dispatch. It does NOT
// authenticate an untrusted caller or authorize a specific file operation.
func (c *Coordinator) IsDeviceActive(deviceID string) (bool, error) {
	if !validDeviceID(deviceID) {
		return false, ErrDenied
	}
	active := false
	err := c.db.View(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		var row Device
		if err := decode(tx.Bucket(devicesBucket).Get([]byte(deviceID)), &row); err != nil {
			return ErrDenied
		}
		if row.Revoked {
			return ErrRevoked
		}
		active = true
		return nil
	})
	return active, err
}
