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
	"net"
	"testing"
	"time"

	"github.com/blinklabs-io/gouroboros/protocol"
	"github.com/blinklabs-io/gouroboros/protocol/messagesubmission"
)

// Closing a peer whose protocol send queue is full must return, not wait for
// the queue to drain: the peer never answers, so it never will.
func TestPeerCloseReturnsWithFullSendQueue(t *testing.T) {
	t.Parallel()
	node := newHandshakeTestNode(t, "127.0.0.1:0", nil)
	addr := node.ListenAddr()
	if addr == nil {
		t.Fatal("node is not listening")
	}
	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// The handshake completes and the peer then stays silent.
	runHandshake(t, conn, false)

	svc := node.NodeToNodeService()
	if svc == nil {
		t.Fatal("node has no networking service")
	}
	var peer *nodeToNodePeerConnection
	deadline := time.After(30 * time.Second)
	for peer == nil {
		svc.mu.Lock()
		for p := range svc.peers {
			peer = p
		}
		svc.mu.Unlock()
		if peer == nil {
			select {
			case <-deadline:
				t.Fatal("peer never connected")
			case <-time.After(time.Millisecond):
			}
		}
	}
	if peer.protoVersion < 2 {
		t.Fatalf("negotiated version %d, want one where the server sends MsgDone", peer.protoVersion)
	}
	// The message submission idle state: its identifier is not exported.
	idle := protocol.NewState(2, "idle")
	proto := peer.messageSubmission.Server.ProtocolInstance()
	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The server sends its first request, then waits on the silent peer for
	// the reply, so everything queued from here on stays queued.
	if err := proto.WaitForStateExit(waitCtx, idle); err != nil {
		t.Fatalf("wait for the first request: %v", err)
	}

	// The protocol's send queue holds 80 messages and nothing drains it while
	// the peer holds agency, so the 80 sends below leave it full.
	filled := make(chan struct{})
	go func() {
		for i := 0; i < 80; i++ {
			if err := proto.SendMessageContext(
				waitCtx,
				messagesubmission.NewMsgDone(peer.protoVersion),
			); err != nil {
				return
			}
		}
		close(filled)
	}()
	select {
	case <-filled:
	case <-waitCtx.Done():
		t.Fatal("send queue did not fill")
	}

	closed := make(chan struct{})
	go func() {
		peer.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-waitCtx.Done():
		t.Fatal("Close blocked on the full send queue")
	}
}
