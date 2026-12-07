// Copyright 2026, Retrocomp Networks Foundation, Inc.
//
// This file is part of RCN endpoint, a user-facing program to make
// management of an RCN endpoint easy.
//
// librcn-api is free software: you can redistribute it and/or
// modify it under the terms of the GNU General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.

// Package pqdaemon implements the live peer-to-peer ML-KEM-1024 UDP daemon
// that negotiates and periodically rotates pairwise WireGuard PresharedKeys
// for authorized endpoints in a verified RCN KeyTable.
package pqdaemon

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"retrocomp.network/pkg/keytable"
	"retrocomp.network/pkg/pqpsk"
)

const (
	// ProtocolVersion is the fixed wire protocol version for RCN PQ PSK datagrams.
	ProtocolVersion uint8 = 1

	// MsgTypeInit identifies an initiator's ML-KEM-1024 encapsulation datagram.
	MsgTypeInit uint8 = 1

	// MsgTypeResp identifies a responder's ML-KEM-1024 encapsulation reply.
	MsgTypeResp uint8 = 2

	// FlagAuthenticated indicates the datagram carries an appended 32-byte
	// HMAC-SHA256 authentication tag derived from static-static X25519 between
	// sender and recipient WireGuard keys.
	FlagAuthenticated uint16 = 0x0001

	headerSize = 4 + 1 + 1 + 2 + 8 + 8 + keytable.WGKeySize

	// MessageSize is the exact byte length of an unauthenticated v1 PQ PSK UDP
	// datagram:
	// Magic[4] | Version[1] | Type[1] | Flags[2] | Epoch[8] | SessionID[8] |
	// SenderWGPub[32] | Ciphertext[1568] = 1,624 bytes.
	MessageSize = headerSize + pqpsk.MLKEM1024CiphertextSize

	// AuthTagSize is the byte length of the appended HMAC-SHA256 tag when
	// FlagAuthenticated is set.
	AuthTagSize = sha256.Size

	// AuthenticatedMessageSize is the exact byte length of an authenticated v1
	// PQ PSK UDP datagram (MessageSize + AuthTagSize = 1,656 bytes).
	AuthenticatedMessageSize = MessageSize + AuthTagSize
)

// Magic is the 4-byte ASCII wire prefix identifying RCN PQ PSK datagrams.
var Magic = [4]byte{'R', 'C', 'N', 'P'}

// Wire protocol sentinel errors returned by EncodeMessage and ParseMessage.
var (
	ErrNilMessage         = errors.New("pqdaemon: message is nil")
	ErrInvalidMessageSize = errors.New("pqdaemon: invalid message size")
	ErrInvalidMagic       = errors.New("pqdaemon: invalid protocol magic")
	ErrUnsupportedVersion = errors.New("pqdaemon: unsupported protocol version")
	ErrInvalidMessageType = errors.New("pqdaemon: invalid message type")
	ErrNonZeroFlags       = errors.New("pqdaemon: reserved flags must be zero")
)

// Message represents one versioned ML-KEM-1024 PSK exchange datagram.
type Message struct {
	Version     uint8
	Type        uint8
	Flags       uint16
	Epoch       uint64
	SessionID   uint64
	SenderWGPub [keytable.WGKeySize]byte
	Ciphertext  [pqpsk.MLKEM1024CiphertextSize]byte
	AuthTag     [AuthTagSize]byte
}

// EncodeMessage validates m and serializes it into a big-endian UDP datagram
// (1,624 bytes when unauthenticated, or 1,656 bytes when FlagAuthenticated is set).
func EncodeMessage(m *Message) ([]byte, error) {
	if m == nil {
		return nil, ErrNilMessage
	}
	if m.Version != ProtocolVersion {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, m.Version)
	}
	if m.Type != MsgTypeInit && m.Type != MsgTypeResp {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidMessageType, m.Type)
	}
	if m.Flags&^FlagAuthenticated != 0 {
		return nil, fmt.Errorf("%w: got 0x%04x", ErrNonZeroFlags, m.Flags)
	}

	authenticated := m.Flags&FlagAuthenticated != 0
	size := MessageSize
	if authenticated {
		size = AuthenticatedMessageSize
	}

	buf := make([]byte, size)
	copy(buf[0:4], Magic[:])
	buf[4] = m.Version
	buf[5] = m.Type
	binary.BigEndian.PutUint16(buf[6:8], m.Flags)
	binary.BigEndian.PutUint64(buf[8:16], m.Epoch)
	binary.BigEndian.PutUint64(buf[16:24], m.SessionID)
	copy(buf[24:56], m.SenderWGPub[:])
	copy(buf[56:MessageSize], m.Ciphertext[:])
	if authenticated {
		copy(buf[MessageSize:AuthenticatedMessageSize], m.AuthTag[:])
	}
	return buf, nil
}

// ParseMessage strictly validates pkt as a v1 PQ PSK datagram (1,624 bytes
// unauthenticated, or 1,656 bytes with FlagAuthenticated set). It never panics
// on arbitrary or malformed input.
func ParseMessage(pkt []byte) (*Message, error) {
	if len(pkt) != MessageSize && len(pkt) != AuthenticatedMessageSize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d or %d", ErrInvalidMessageSize, len(pkt), MessageSize, AuthenticatedMessageSize)
	}
	if pkt[0] != Magic[0] || pkt[1] != Magic[1] || pkt[2] != Magic[2] || pkt[3] != Magic[3] {
		return nil, ErrInvalidMagic
	}
	version := pkt[4]
	if version != ProtocolVersion {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, version)
	}
	msgType := pkt[5]
	if msgType != MsgTypeInit && msgType != MsgTypeResp {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidMessageType, msgType)
	}
	flags := binary.BigEndian.Uint16(pkt[6:8])
	if flags&^FlagAuthenticated != 0 {
		return nil, fmt.Errorf("%w: got 0x%04x", ErrNonZeroFlags, flags)
	}
	authenticated := flags&FlagAuthenticated != 0
	if authenticated && len(pkt) != AuthenticatedMessageSize {
		return nil, fmt.Errorf("%w: authenticated message got %d bytes, want %d", ErrInvalidMessageSize, len(pkt), AuthenticatedMessageSize)
	}
	if !authenticated && len(pkt) != MessageSize {
		return nil, fmt.Errorf("%w: unauthenticated message got %d bytes, want %d", ErrInvalidMessageSize, len(pkt), MessageSize)
	}

	msg := &Message{
		Version:   version,
		Type:      msgType,
		Flags:     flags,
		Epoch:     binary.BigEndian.Uint64(pkt[8:16]),
		SessionID: binary.BigEndian.Uint64(pkt[16:24]),
	}
	copy(msg.SenderWGPub[:], pkt[24:56])
	copy(msg.Ciphertext[:], pkt[56:MessageSize])
	if authenticated {
		copy(msg.AuthTag[:], pkt[MessageSize:AuthenticatedMessageSize])
	}
	return msg, nil
}
