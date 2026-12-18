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
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/blinklabs-io/gouroboros/cbor"
)

// dmq-node verifies a message's KES signature over the payload's own CBOR
// bytes, so a message from either KES signer must pass the authenticator,
// which checks those same bytes.
func TestKESSignedMessagesPassAuthentication(t *testing.T) {
	payload := DmqMessagePayload{
		MessageBody: bytes.Repeat([]byte{'a'}, 100),
		ExpiresAt:   uint32(time.Now().Add(time.Minute).Unix()),
	}
	signers := map[string]func(t *testing.T, dir string) Signer{
		"file signer": func(t *testing.T, dir string) Signer {
			kesPath, opcertPath := writeSignerFixtures(t, dir, 0)
			signer, err := NewFileSigner(FileSignerConfig{
				KESSigningKeyPath:          kesPath,
				OperationalCertificatePath: opcertPath,
			})
			if err != nil {
				t.Fatal(err)
			}
			return signer
		},
		"KES provider signer": func(t *testing.T, dir string) Signer {
			kesPath, opcertPath := writeSignerFixtures(t, dir, 0)
			params := NetworkParams{
				Start:             time.Unix(0, 0).UTC(),
				SlotLength:        time.Second,
				EpochLength:       100,
				SlotsPerKESPeriod: 10,
				MaxKESEvolutions:  60,
			}
			provider, err := NewKESSignerWithClock(
				kesPath, opcertPath, params,
				func() time.Time { return params.Start },
			)
			if err != nil {
				t.Fatal(err)
			}
			return NewKESSigningProviderSigner(provider)
		},
	}
	for name, newSigner := range signers {
		t.Run(name, func(t *testing.T) {
			signer := newSigner(t, t.TempDir())
			msg, err := signer.Sign(context.Background(), "topic", payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := testAuthenticator(t).VerifyMessage(msg); err != nil {
				t.Fatalf("authentication: %v", err)
			}
			payloadCBOR, err := cbor.Encode(msg.Payload)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := PayloadSigningBytes(msg.Payload)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(signed, payloadCBOR) {
				t.Fatal("signing bytes are not the payload's own CBOR")
			}
		})
	}
}
