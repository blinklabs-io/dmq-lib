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
	"errors"
	"testing"
	"time"
)

func TestExpiresAtAddsBeforeTruncatingToSeconds(t *testing.T) {
	now := time.Unix(100, int64(900*time.Millisecond))
	ttl := 200 * time.Millisecond

	got, err := ExpiresAt(now, ttl)
	if err != nil {
		t.Fatalf("ExpiresAt: %v", err)
	}
	want := uint32(now.Add(ttl).Unix())
	if got != want {
		t.Fatalf("ExpiresAt = %d, want %d", got, want)
	}
}

func TestExpiresAtRejectsOutOfRangeAfterFractionalCarry(t *testing.T) {
	now := time.Unix(MaxMessageExpiresAtUnix, int64(900*time.Millisecond))

	_, err := ExpiresAt(now, 200*time.Millisecond)
	if !errors.Is(err, ErrMessageExpiryOutOfRange) {
		t.Fatalf("ExpiresAt error = %v, want %v", err, ErrMessageExpiryOutOfRange)
	}
}

func TestExpiresAtRejectsUnsignableZeroExpiry(t *testing.T) {
	t.Parallel()
	ttl := 30 * time.Minute

	for _, tc := range []struct {
		name    string
		now     time.Time
		want    uint32
		wantErr bool
	}{
		{"well before the epoch", time.Unix(-3600, 0), 0, true},
		{"exactly at the epoch", time.Unix(-1800, 0), 0, true},
		{"one second after the epoch", time.Unix(-1799, 0), 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ExpiresAt(tc.now, ttl)
			if tc.wantErr {
				if !errors.Is(err, ErrMessageExpiryOutOfRange) {
					t.Fatalf(
						"ExpiresAt = %d, %v, want %v",
						got,
						err,
						ErrMessageExpiryOutOfRange,
					)
				}
				_, err := NewMessagePayload(tc.now, ttl, make([]byte, MinMessageBodyBytes))
				if !errors.Is(err, ErrMessageExpiryOutOfRange) {
					t.Fatalf(
						"NewMessagePayload error = %v, want %v",
						err,
						ErrMessageExpiryOutOfRange,
					)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("ExpiresAt = %d, %v, want %d", got, err, tc.want)
			}
		})
	}
}

func TestMessageBodyMinimumSize(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_000_000, 0)

	small := make([]byte, MinMessageBodyBytes-1)
	if err := ValidateMessageBody(small); !errors.Is(err, ErrMessageBodyTooSmall) {
		t.Fatalf("ValidateMessageBody(%d bytes) = %v, want %v", len(small), err, ErrMessageBodyTooSmall)
	}
	if _, err := NewMessagePayload(now, 0, small); !errors.Is(err, ErrMessageBodyTooSmall) {
		t.Fatalf("NewMessagePayload(%d bytes) = %v, want %v", len(small), err, ErrMessageBodyTooSmall)
	}

	exact := make([]byte, MinMessageBodyBytes)
	if err := ValidateMessageBody(exact); err != nil {
		t.Fatalf("ValidateMessageBody(%d bytes): %v", len(exact), err)
	}
	if _, err := NewMessagePayload(now, 0, exact); err != nil {
		t.Fatalf("NewMessagePayload(%d bytes): %v", len(exact), err)
	}
}
