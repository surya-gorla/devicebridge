package pairedlink

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"
	"testing"
	"time"
)

type protectedConnectionKey struct {
	key  ed25519.PrivateKey
	deny bool
}

func (k *protectedConnectionKey) Public() crypto.PublicKey { return k.key.Public() }
func (k *protectedConnectionKey) Sign(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	if k.deny {
		return nil, errors.New("protected device key unavailable")
	}
	return k.key.Sign(random, message, options)
}

func TestConnectionUsesOpaqueDeviceKeyAndDeniesUnavailableSigning(t *testing.T) {
	for _, denied := range []bool{false, true} {
		f := newFixture(t)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		key := &protectedConnectionKey{key: f.private, deny: denied}
		session, err := ConnectWithKey(ctx, f.url, f.device.ID, key)
		if denied {
			if err == nil || session != nil {
				t.Fatal("unavailable key attached an enrolled device")
			}
			if f.server.IsConnected(f.device.ID) {
				t.Fatal("failed key proof left an active device")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := session.Ping(ctx); err != nil {
			t.Fatal(err)
		}
		if err := session.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
