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

// poolSigner signs every message for the pool whose keys derive from seed at
// KES period 0, over the
// payload's own CBOR bytes as dmq-node verifies them.
func poolSigner(t *testing.T, seed byte) Signer {
	t.Helper()
	cold := ed25519.NewKeyFromSeed(bytesOf(ed25519.SeedSize, seed))
	sk, vkey, err := kes.KeyGen(kes.CardanoKesDepth, bytesOf(32, seed+1))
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

func spacingManager(
	t *testing.T,
	clock Clock,
	maxMessages int,
) *Manager {
	t.Helper()
	m := NewManager(ManagerConfig{Clock: clock})
	if err := m.RegisterTopic("topic", TopicConfig{
		TTL:   TTLPolicy{DefaultTTL: 5 * time.Minute},
		Queue: QueueConfig{MaxMessages: maxMessages},
		Authentication: AuthenticationConfig{
			Required:      true,
			Authenticator: testAuthenticator(t),
		},
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// signedAt signs a message with the given wire expiry, whatever the clock.
func signedAt(
	t *testing.T,
	signer Signer,
	name string,
	expiresAt uint32,
) *DmqMessage {
	t.Helper()
	msg, err := signer.Sign(context.Background(), "topic", DmqMessagePayload{
		MessageBody: testBody(name),
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// dmq-node spaces a pool's messages by their signed expiry, not by when they
// arrive. A message whose expiry is a minute past the pool's last is accepted
// one second after it, and one whose expiry is closer than that is refused.
func TestSubmitSpacesAPoolsMessagesByExpiry(t *testing.T) {
	t.Parallel()
	clock := &steppedClock{now: time.Now().Truncate(time.Second)}
	m := spacingManager(t, clock, 0)
	signer := poolSigner(t, 0x51)
	ctx := context.Background()
	first := uint32(clock.Now().Unix()) + 300

	if err := m.SubmitSigned(ctx, "topic", signedAt(t, signer, "first", first)); err != nil {
		t.Fatalf("first: %v", err)
	}
	clock.advance(time.Second)
	if err := m.SubmitSigned(ctx, "topic", signedAt(t, signer, "a minute on", first+60)); err != nil {
		t.Fatalf("expiry a minute later, one second after: %v", err)
	}
	clock.advance(time.Second)
	err := m.SubmitSigned(ctx, "topic", signedAt(t, signer, "half a minute on", first+90))
	if !errors.Is(err, pcommon.ErrMessageTooFrequent) {
		t.Fatalf("expiry half a minute later: %v, want too frequent", err)
	}
}

// A message refused for a full queue was never admitted, so it must not
// reserve its pool's spacing slot against the pool's next message.
func TestQueueFullRefusalDoesNotReserveSpacing(t *testing.T) {
	t.Parallel()
	clock := &steppedClock{now: time.Now().Truncate(time.Second)}
	m := spacingManager(t, clock, 1)
	other := poolSigner(t, 0x61)
	pool := poolSigner(t, 0x51)
	ctx := context.Background()
	now := uint32(clock.Now().Unix())

	if err := m.SubmitSigned(ctx, "topic", signedAt(t, other, "filler", now+10)); err != nil {
		t.Fatalf("filler: %v", err)
	}
	err := m.SubmitSigned(ctx, "topic", signedAt(t, pool, "refused", now+300))
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("refused: %v, want queue full", err)
	}
	// The filler expires and leaves the queue.
	clock.advance(11 * time.Second)
	if err := m.SubmitSigned(ctx, "topic", signedAt(t, pool, "next", now+330)); err != nil {
		t.Fatalf("next message of the pool after a queue-full refusal: %v", err)
	}
}
