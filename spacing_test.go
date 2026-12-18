// Copyright 2026 Blink Labs Software
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dmq

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/kes"
	pcommon "github.com/blinklabs-io/gouroboros/protocol/common"
)

type steppedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *steppedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *steppedClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// poolSigner signs every message for one pool at KES period 0, over the
// payload's own CBOR bytes as dmq-node verifies them.
func poolSigner(t *testing.T) Signer {
	t.Helper()
	cold := ed25519.NewKeyFromSeed(bytesOf(ed25519.SeedSize, 0x51))
	sk, vkey, err := kes.KeyGen(kes.CardanoKesDepth, bytesOf(32, 0x52))
	if err != nil {
		t.Fatal(err)
	}
	var signable [48]byte
	copy(signable[:32], vkey)
	binary.BigEndian.PutUint64(signable[32:40], 1)
	opCert := OperationalCertificate{
		KESVerificationKey: cloneBytes(vkey),
		IssueNumber:        1,
		ColdSignature:      ed25519.Sign(cold, signable[:]),
	}
	coldVKey := cold.Public().(ed25519.PublicKey)
	return SignerFunc(func(
		_ context.Context,
		_ string,
		payload DmqMessagePayload,
	) (*DmqMessage, error) {
		payload.MessageID = nil
		payloadCBOR, err := cbor.Encode(payload)
		if err != nil {
			return nil, err
		}
		sig, err := kes.Sign(sk, 0, payloadCBOR)
		if err != nil {
			return nil, err
		}
		msg := &DmqMessage{
			Payload:                payload,
			KESSignature:           sig,
			OperationalCertificate: opCert,
			ColdVerificationKey:    cloneBytes(coldVKey),
		}
		if err := msg.SetComputedMessageID(); err != nil {
			return nil, err
		}
		return msg, nil
	})
}

// dmq-node spaces a pool's messages by their signed expiry, not by when they
// arrive: two whose expiries are a minute apart are both accepted however
// quickly one follows the other, and two closer than that are not.
func TestPublishSpacesAPoolsMessagesByExpiry(t *testing.T) {
	start := time.Now()
	clock := &steppedClock{now: start}
	m := NewManager(ManagerConfig{
		Clock:  clock,
		Signer: poolSigner(t),
	})
	if err := m.RegisterTopic("topic", TopicConfig{
		TTL: TTLPolicy{DefaultTTL: 5 * time.Minute},
		Authentication: AuthenticationConfig{
			Required:      true,
			Authenticator: testAuthenticator(t),
		},
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := m.Publish(ctx, "topic", testBody("first")); err != nil {
		t.Fatalf("first: %v", err)
	}
	clock.advance(time.Minute)
	if _, err := m.Publish(ctx, "topic", testBody("a minute later")); err != nil {
		t.Fatalf("expiry a minute later: %v", err)
	}
	clock.advance(30 * time.Second)
	_, err := m.Publish(ctx, "topic", testBody("half a minute later"))
	if !errors.Is(err, pcommon.ErrMessageTooFrequent) {
		t.Fatalf("expiry half a minute later: %v, want too frequent", err)
	}
}
