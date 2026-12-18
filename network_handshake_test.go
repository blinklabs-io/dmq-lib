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

	"github.com/blinklabs-io/gouroboros/connection"
	"github.com/blinklabs-io/gouroboros/muxer"
	"github.com/blinklabs-io/gouroboros/protocol"
	"github.com/blinklabs-io/gouroboros/protocol/handshake"
)

const handshakeTestMagic = 42

// runHandshake runs one side of a DMQ node-to-node handshake on conn and
// returns the version data the other side sent.
func runHandshake(
	t *testing.T,
	conn net.Conn,
	server bool,
) protocol.VersionData {
	t.Helper()
	mux := muxer.New(conn)
	t.Cleanup(func() { _ = mux.Stop(context.Background()) })
	errCh := make(chan error, 1)
	finished := make(chan protocol.VersionData, 1)
	cfg := handshake.NewConfig(
		handshake.WithProtocolVersionMap(
			// Both sides end with the agreed data, whose diffusion mode is
			// initiator-only if either side offered only that, so this side
			// offers both roles to read the other side's mode.
			protocol.GetProtocolVersionMapDMQNtN(
				handshakeTestMagic,
				protocol.DiffusionModeInitiatorAndResponder,
				false,
				false,
			),
		),
		handshake.WithFinishedFunc(
			func(
				_ handshake.CallbackContext,
				_ uint16,
				data protocol.VersionData,
			) error {
				finished <- data
				return nil
			},
		),
	)
	opts := protocol.ProtocolOptions{
		ConnectionId: connection.ConnectionId{
			LocalAddr:  conn.LocalAddr(),
			RemoteAddr: conn.RemoteAddr(),
		},
		Muxer:     mux,
		ErrorChan: errCh,
		Mode:      protocol.ProtocolModeNodeToNode,
	}
	if server {
		opts.Role = protocol.ProtocolRoleServer
		handshake.New(opts, &cfg).Server.Start()
	} else {
		opts.Role = protocol.ProtocolRoleClient
		handshake.New(opts, &cfg).Client.Start()
	}
	mux.StartOnce()
	select {
	case data := <-finished:
		return data
	case err := <-errCh:
		t.Fatalf("handshake: %v", err)
	case err := <-mux.ErrorChan():
		t.Fatalf("muxer: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for handshake")
	}
	return nil
}

func newHandshakeTestNode(
	t *testing.T,
	listen string,
	peers []Peer,
) *TopicNode {
	t.Helper()
	node, err := NewTopicNode(context.Background(), TopicNodeConfig{
		Topic:         "topic",
		ManagerConfig: ManagerConfig{Signer: testSigner(t)},
		TopicConfig: TopicConfig{
			NetworkMagic:   handshakeTestMagic,
			Authentication: AuthenticationConfig{AllowUnauthenticated: true},
		},
		StaticPeers: peers,
		NodeToNode: NodeToNodeConfig{
			ListenAddress:   listen,
			RequestInterval: 10 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewTopicNode: %v", err)
	}
	t.Cleanup(func() { _ = node.Close() })
	return node
}

func TestNodeToNodeListenerAdvertisesResponder(t *testing.T) {
	node := newHandshakeTestNode(t, "127.0.0.1:0", nil)
	addr := node.ListenAddr()
	if addr == nil {
		t.Fatal("listen address is nil")
	}
	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	data := runHandshake(t, conn, false)
	if data.DiffusionMode() != protocol.DiffusionModeInitiatorAndResponder {
		t.Fatal("listening node advertised initiator-only diffusion mode")
	}
}

func TestNodeToNodeDialerDiffusionMode(t *testing.T) {
	for _, tc := range []struct {
		name   string
		listen string
		want   bool
	}{
		{"without listener", "", protocol.DiffusionModeInitiatorOnly},
		{
			"with listener",
			"127.0.0.1:0",
			protocol.DiffusionModeInitiatorAndResponder,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			newHandshakeTestNode(
				t,
				tc.listen,
				[]Peer{{Address: ln.Addr().String()}},
			)
			conn, err := ln.Accept()
			if err != nil {
				t.Fatalf("accept: %v", err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			data := runHandshake(t, conn, true)
			if data.DiffusionMode() != tc.want {
				t.Fatalf(
					"initiator-only diffusion mode = %v, want %v",
					data.DiffusionMode(),
					tc.want,
				)
			}
		})
	}
}
