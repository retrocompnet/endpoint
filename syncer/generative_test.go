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

package syncer_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"retrocomp.network/coord/store"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/wireguard"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
)

func genSeed(t *testing.T) uint64 {
	t.Helper()
	var seed uint64
	if raw := os.Getenv("RCN_GEN_SEED"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 0, 64)
		if err != nil {
			t.Fatalf("parse RCN_GEN_SEED=%q: %v", raw, err)
		}
		seed = parsed
	} else {
		seed = uint64(time.Now().UnixNano())
	}
	t.Logf("generative seed=%d (reproduce with RCN_GEN_SEED=%d)", seed, seed)
	return seed
}

type syncerPoolEntry struct {
	skt       *rcnpb.SignedKeyTable
	epoch     uint64
	expiresAt int64
}

type syncerModelNode struct {
	nodeID    uint64
	pubKey    [keytable.WGKeySize]byte
	mgmtIP    uint32
	clientIPs map[uint32]struct{}
}

func peerConfigsEqual(a, b []wireguard.PeerConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].NodeID != b[i].NodeID ||
			a[i].PublicKey != b[i].PublicKey ||
			a[i].RelayRegion != b[i].RelayRegion ||
			!slices.Equal(a[i].AllowedIPs, b[i].AllowedIPs) ||
			!slices.Equal(a[i].Endpoints, b[i].Endpoints) {
			return false
		}
	}
	return true
}

func freshSyncerKey(seed, seq uint64) [keytable.WGKeySize]byte {
	var k [keytable.WGKeySize]byte
	for i := range 8 {
		k[i] = byte(seed >> (8 * i))
		k[8+i] = byte(seq >> (8 * i))
		k[16+i] = byte((seed ^ (seq * 0x9e3779b97f4a7c15)) >> (8 * i))
		k[24+i] = byte((seed + seq*131) >> (8 * i))
	}
	return k
}

func decodePoolEntry(t *testing.T, seed uint64, step int, skt *rcnpb.SignedKeyTable) *syncerPoolEntry {
	t.Helper()
	kt := &rcnpb.KeyTable{}
	if err := proto.Unmarshal(skt.CanonicalPayload, kt); err != nil {
		t.Fatalf("seed=%d step=%d unmarshal CanonicalPayload: %v", seed, step, err)
	}
	return &syncerPoolEntry{
		skt:       proto.Clone(skt).(*rcnpb.SignedKeyTable),
		epoch:     kt.Epoch,
		expiresAt: kt.ExpiresAtUnix,
	}
}

func TestGenerativeByzantineAndRestartSyncer(t *testing.T) {
	t.Parallel()

	seed := genSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))

	leaseTTL := time.Duration(5+rng.IntN(26)) * time.Minute
	clk := &testClock{now: time.Unix(1_700_000_000+rng.Int64N(1_000_000), 0).UTC()}

	signer, err := keytable.GenerateSignerV1("coord-syncer-gen-v1")
	if err != nil {
		t.Fatalf("seed=%d GenerateSignerV1() error: %v", seed, err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("seed=%d NewVerifier() error: %v", seed, err)
	}
	st, err := store.NewMemoryStore(signer, leaseTTL, clk.Now)
	if err != nil {
		t.Fatalf("seed=%d NewMemoryStore() error: %v", seed, err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("MemoryStore.Close() error: %v", closeErr)
		}
	})

	dbPath := filepath.Join(t.TempDir(), "syncer-gen.db")
	database := openEndpointDB(t, dbPath)
	t.Cleanup(func() {
		if database != nil {
			if closeErr := database.Close(); closeErr != nil {
				t.Errorf("database.Close() error: %v", closeErr)
			}
		}
	})

	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("seed=%d EnsureKeyPair() error: %v", seed, err)
	}

	s, err := syncer.New(syncer.Config{
		Verifier:   verifier,
		Backend:    backend,
		DB:         database,
		SelfPubKey: selfPub,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("seed=%d syncer.New() error: %v", seed, err)
	}

	activeNodes := make(map[uint64]*syncerModelNode)
	revokedAtEpoch := make(map[[keytable.WGKeySize]byte]uint64)
	usedIPs := make(map[uint32]struct{})
	var deliveryPool []*syncerPoolEntry

	nextNodeID := uint64(2)
	nextKeySeq := uint64(1)
	nextMgmtHost := uint32(2)
	nextClientHost := uint32(1)

	freshMgmtIP := func() uint32 {
		for {
			h := nextMgmtHost
			nextMgmtHost++
			ip := keytable.IPv4(10, 253, byte((h>>8)&0xff), byte(h&0xff))
			if _, used := usedIPs[ip]; !used {
				return ip
			}
		}
	}
	freshClientIP := func() uint32 {
		for {
			h := nextClientHost
			nextClientHost++
			second := byte(128 + ((h >> 16) % 64))
			ip := keytable.IPv4(10, second, byte((h>>8)&0xff), byte(h&0xff))
			if _, used := usedIPs[ip]; !used {
				return ip
			}
		}
	}
	sortedActiveIDs := func(includeSelf bool) []uint64 {
		ids := make([]uint64, 0, len(activeNodes))
		for id := range activeNodes {
			if !includeSelf && id == 1 {
				continue
			}
			ids = append(ids, id)
		}
		slices.Sort(ids)
		return ids
	}

	// Enroll self as node 1 so every valid table can include self and remote peers.
	selfMgmtIP := keytable.IPv4(10, 253, 0, 1)
	initSKT, err := st.EnrollNode(1, selfPub, selfMgmtIP, []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.1", Port: 51820}}, "us-east")
	if err != nil {
		t.Fatalf("seed=%d EnrollNode(self) error: %v", seed, err)
	}
	usedIPs[selfMgmtIP] = struct{}{}
	activeNodes[1] = &syncerModelNode{
		nodeID:    1,
		pubKey:    selfPub,
		mgmtIP:    selfMgmtIP,
		clientIPs: make(map[uint32]struct{}),
	}
	deliveryPool = append(deliveryPool, decodePoolEntry(t, seed, -1, initSKT))

	var maxSeenEpoch uint64

	deliverEntry := func(step int, entry *syncerPoolEntry) {
		t.Helper()
		beforePeers := backend.Peers()
		beforeEpoch := s.Status().Epoch
		nowUnix := clk.Now().Unix()

		applyErr := s.ApplySignedTable(entry.skt)

		switch {
		case entry.epoch <= beforeEpoch:
			if !errors.Is(applyErr, keytable.ErrEpochRollback) {
				t.Fatalf("seed=%d step=%d replay/stale epoch %d (cur=%d): ApplySignedTable() error = %v, want %v",
					seed, step, entry.epoch, beforeEpoch, applyErr, keytable.ErrEpochRollback)
			}
			if !peerConfigsEqual(backend.Peers(), beforePeers) {
				t.Fatalf("seed=%d step=%d replay/stale epoch %d mutated backend peers", seed, step, entry.epoch)
			}
			if got := s.Status().Epoch; got != beforeEpoch {
				t.Fatalf("seed=%d step=%d replay/stale epoch changed Status().Epoch from %d to %d", seed, step, beforeEpoch, got)
			}
		case nowUnix > entry.expiresAt:
			if !errors.Is(applyErr, keytable.ErrLeaseExpired) {
				t.Fatalf("seed=%d step=%d expired table epoch %d (now=%d expires=%d): ApplySignedTable() error = %v, want %v",
					seed, step, entry.epoch, nowUnix, entry.expiresAt, applyErr, keytable.ErrLeaseExpired)
			}
			if !peerConfigsEqual(backend.Peers(), beforePeers) {
				t.Fatalf("seed=%d step=%d expired table epoch %d mutated backend peers", seed, step, entry.epoch)
			}
			if got := s.Status().Epoch; got != beforeEpoch {
				t.Fatalf("seed=%d step=%d expired table changed Status().Epoch from %d to %d", seed, step, beforeEpoch, got)
			}
		default:
			if applyErr != nil {
				t.Fatalf("seed=%d step=%d valid table epoch %d (prev=%d) unexpected error: %v",
					seed, step, entry.epoch, beforeEpoch, applyErr)
			}
			gotStatus := s.Status()
			if gotStatus.Epoch != entry.epoch {
				t.Fatalf("seed=%d step=%d accepted epoch = %d, want %d", seed, step, gotStatus.Epoch, entry.epoch)
			}
			if gotStatus.LeaseExpired {
				t.Fatalf("seed=%d step=%d accepted non-expired table has LeaseExpired=true", seed, step)
			}
			if !peerConfigsEqual(backend.Peers(), gotStatus.Peers) {
				t.Fatalf("seed=%d step=%d backend.Peers() diverged from Status().Peers", seed, step)
			}
		}
	}

	checkStepInvariants := func(step int, checkedLease bool) {
		t.Helper()
		gotStatus := s.Status()

		// Anti-rollback monotonicity across live sync and restarts.
		if gotStatus.Epoch < maxSeenEpoch {
			t.Fatalf("seed=%d step=%d Status().Epoch regressed: got %d, prev max %d",
				seed, step, gotStatus.Epoch, maxSeenEpoch)
		}
		maxSeenEpoch = gotStatus.Epoch

		if maxSeenEpoch > 0 {
			persisted := database.GetKeyString(syncer.LastSeenEpochSettingKey)
			wantPersisted := strconv.FormatUint(maxSeenEpoch, 10)
			if persisted != wantPersisted {
				t.Fatalf("seed=%d step=%d SQLite %s = %q, want %q",
					seed, step, syncer.LastSeenEpochSettingKey, persisted, wantPersisted)
			}
		}

		peers := backend.Peers()
		if checkedLease && !gotStatus.ExpiresAt.IsZero() && clk.Now().Unix() > gotStatus.ExpiresAt.Unix() {
			if len(peers) != 0 {
				t.Fatalf("seed=%d step=%d after CheckLease on expired lease: len(backend.Peers()) = %d, want 0",
					seed, step, len(peers))
			}
			if !gotStatus.LeaseExpired {
				t.Fatalf("seed=%d step=%d after CheckLease on expired lease: Status().LeaseExpired = false, want true",
					seed, step)
			}
		}
		if gotStatus.LeaseExpired && len(peers) != 0 {
			t.Fatalf("seed=%d step=%d LeaseExpired=true but backend still has %d peers", seed, step, len(peers))
		}

		// Verify peer invariants: zero revoked peers (at <= accepted epoch),
		// self excluded, strictly sorted NodeID, globally disjoint AllowedIPs.
		seenIPs := make(map[uint32]uint64)
		for i, p := range peers {
			if p.PublicKey == selfPub {
				t.Fatalf("seed=%d step=%d backend.Peers() unexpectedly contains selfPubKey", seed, step)
			}
			if revEpoch, wasRevoked := revokedAtEpoch[p.PublicKey]; wasRevoked && revEpoch <= gotStatus.Epoch {
				t.Fatalf("seed=%d step=%d backend.Peers() contains key revoked at epoch %d while synced to epoch %d",
					seed, step, revEpoch, gotStatus.Epoch)
			}
			if i > 0 && peers[i-1].NodeID >= p.NodeID {
				t.Fatalf("seed=%d step=%d backend.Peers() not sorted by NodeID: %d >= %d",
					seed, step, peers[i-1].NodeID, p.NodeID)
			}
			for _, ip := range p.AllowedIPs {
				if prevOwner, dup := seenIPs[ip]; dup {
					t.Fatalf("seed=%d step=%d overlapping AllowedIP %s between nodes %d and %d",
						seed, step, keytable.FormatIPv4(ip), prevOwner, p.NodeID)
				}
				seenIPs[ip] = p.NodeID
			}
		}
	}

	const numSteps = 240
	for step := range numSteps {
		action := rng.IntN(10)
		// Bias early steps to enroll remote peers so topology is rich immediately.
		if len(activeNodes) < 3 && step < 6 {
			action = 0
		}

		checkedLease := false

		switch action {
		case 0, 1, 2, 3: // Valid server mutation + adversarial delivery scheduling.
			var skt *rcnpb.SignedKeyTable
			mutOp := rng.IntN(6)
			if len(activeNodes) < 3 && step < 6 {
				mutOp = 0
			}
			switch mutOp {
			case 0: // EnrollNode
				if len(activeNodes) >= 10 {
					skt, err = st.RefreshLease()
					if err != nil {
						t.Fatalf("seed=%d step=%d RefreshLease() error: %v", seed, step, err)
					}
					break
				}
				nodeID := nextNodeID
				nextNodeID++
				pk := freshSyncerKey(seed, nextKeySeq)
				nextKeySeq++
				mgmtIP := freshMgmtIP()
				underlays := []*rcnpb.UnderlayEndpoint{
					{Host: fmt.Sprintf("198.51.100.%d", 2+rng.IntN(250)), Port: uint32(50000 + rng.IntN(10000))},
				}
				skt, err = st.EnrollNode(nodeID, pk, mgmtIP, underlays, fmt.Sprintf("region-%d", rng.IntN(3)))
				if err != nil {
					t.Fatalf("seed=%d step=%d EnrollNode(%d) error: %v", seed, step, nodeID, err)
				}
				usedIPs[mgmtIP] = struct{}{}
				activeNodes[nodeID] = &syncerModelNode{
					nodeID:    nodeID,
					pubKey:    pk,
					mgmtIP:    mgmtIP,
					clientIPs: make(map[uint32]struct{}),
				}

			case 1: // AllocateClientIP
				ids := sortedActiveIDs(true)
				nid := ids[rng.IntN(len(ids))]
				cip := freshClientIP()
				skt, err = st.AllocateClientIP(nid, cip)
				if err != nil {
					t.Fatalf("seed=%d step=%d AllocateClientIP(%d) error: %v", seed, step, nid, err)
				}
				usedIPs[cip] = struct{}{}
				activeNodes[nid].clientIPs[cip] = struct{}{}

			case 2: // ReleaseClientIP
				ids := sortedActiveIDs(true)
				var withClients []uint64
				for _, id := range ids {
					if len(activeNodes[id].clientIPs) > 0 {
						withClients = append(withClients, id)
					}
				}
				if len(withClients) == 0 {
					skt, err = st.RefreshLease()
					if err != nil {
						t.Fatalf("seed=%d step=%d RefreshLease() error: %v", seed, step, err)
					}
					break
				}
				nid := withClients[rng.IntN(len(withClients))]
				cips := make([]uint32, 0, len(activeNodes[nid].clientIPs))
				for ip := range activeNodes[nid].clientIPs {
					cips = append(cips, ip)
				}
				slices.Sort(cips)
				cip := cips[rng.IntN(len(cips))]
				skt, err = st.ReleaseClientIP(nid, cip)
				if err != nil {
					t.Fatalf("seed=%d step=%d ReleaseClientIP(%d) error: %v", seed, step, nid, err)
				}
				delete(activeNodes[nid].clientIPs, cip)
				delete(usedIPs, cip)

			case 3: // RotateKey (remote nodes so selfPubKey stays constant for syncer)
				remoteIDs := sortedActiveIDs(false)
				if len(remoteIDs) == 0 {
					skt, err = st.RefreshLease()
					if err != nil {
						t.Fatalf("seed=%d step=%d RefreshLease() error: %v", seed, step, err)
					}
					break
				}
				nid := remoteIDs[rng.IntN(len(remoteIDs))]
				oldKey := activeNodes[nid].pubKey
				newKey := freshSyncerKey(seed, nextKeySeq)
				nextKeySeq++
				skt, err = st.RotateKey(nid, newKey)
				if err != nil {
					t.Fatalf("seed=%d step=%d RotateKey(%d) error: %v", seed, step, nid, err)
				}
				entry := decodePoolEntry(t, seed, step, skt)
				revokedAtEpoch[oldKey] = entry.epoch
				activeNodes[nid].pubKey = newKey

			case 4: // RevokeNode (remote nodes only)
				remoteIDs := sortedActiveIDs(false)
				if len(remoteIDs) == 0 {
					skt, err = st.RefreshLease()
					if err != nil {
						t.Fatalf("seed=%d step=%d RefreshLease() error: %v", seed, step, err)
					}
					break
				}
				nid := remoteIDs[rng.IntN(len(remoteIDs))]
				node := activeNodes[nid]
				skt, err = st.RevokeNode(nid)
				if err != nil {
					t.Fatalf("seed=%d step=%d RevokeNode(%d) error: %v", seed, step, nid, err)
				}
				entry := decodePoolEntry(t, seed, step, skt)
				revokedAtEpoch[node.pubKey] = entry.epoch
				delete(usedIPs, node.mgmtIP)
				for cip := range node.clientIPs {
					delete(usedIPs, cip)
				}
				delete(activeNodes, nid)

			case 5: // RefreshLease
				skt, err = st.RefreshLease()
				if err != nil {
					t.Fatalf("seed=%d step=%d RefreshLease() error: %v", seed, step, err)
				}
			}

			entry := decodePoolEntry(t, seed, step, skt)
			deliveryPool = append(deliveryPool, entry)

			// Schedule delivery: latest, dropped, random out-of-order/replay, or replay+latest.
			switch rng.IntN(4) {
			case 0: // Latest delivery
				deliverEntry(step, entry)
			case 1: // Dropped (stays in pool for future out-of-order delivery)
			case 2: // Random entry from pool (out-of-order / replay / expired)
				pick := deliveryPool[rng.IntN(len(deliveryPool))]
				deliverEntry(step, pick)
			case 3: // Replay an older entry then deliver latest
				pick := deliveryPool[rng.IntN(len(deliveryPool))]
				deliverEntry(step, pick)
				deliverEntry(step, entry)
			}

		case 4: // Adversarial pool delivery (out-of-order, replayed, or latest).
			pick := deliveryPool[rng.IntN(len(deliveryPool))]
			deliverEntry(step, pick)

		case 5, 6: // Adversarial Byzantine injection.
			beforePeers := backend.Peers()
			beforeEpoch := s.Status().Epoch
			base := deliveryPool[len(deliveryPool)-1]
			tampered := proto.Clone(base.skt).(*rcnpb.SignedKeyTable)

			var wantErr error
			attack := rng.IntN(6)
			switch attack {
			case 0: // Flip random bit in CanonicalPayload
				idx := rng.IntN(len(tampered.CanonicalPayload))
				tampered.CanonicalPayload[idx] ^= byte(1 << uint(rng.IntN(8)))
				wantErr = keytable.ErrInvalidSignature
			case 1: // Strip ECDSA signature
				tampered.Signatures = tampered.Signatures[1:]
				wantErr = keytable.ErrInvalidSignatureSet
			case 2: // Strip ML-DSA signature
				tampered.Signatures = tampered.Signatures[:1]
				wantErr = keytable.ErrInvalidSignatureSet
			case 3: // Suite-version downgrade
				tampered.SuiteVersion = rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_UNSPECIFIED
				wantErr = keytable.ErrSuiteDowngrade
			case 4: // Unknown key ID
				tampered.Signatures[0].KeyId = "coord-byzantine-unknown"
				tampered.Signatures[1].KeyId = "coord-byzantine-unknown"
				wantErr = keytable.ErrUnknownKeyID
			case 5: // Validly signed, higher-epoch, already-expired table
				expiredKT := &rcnpb.KeyTable{
					Epoch:         maxSeenEpoch + 1000 + uint64(step),
					IssuedAtUnix:  clk.Now().Add(-2 * leaseTTL).Unix(),
					ExpiresAtUnix: clk.Now().Add(-time.Second).Unix(),
					SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
				}
				tampered, err = signer.SignKeyTable(expiredKT)
				if err != nil {
					t.Fatalf("seed=%d step=%d SignKeyTable(expired) error: %v", seed, step, err)
				}
				wantErr = keytable.ErrLeaseExpired
			}

			applyErr := s.ApplySignedTable(tampered)
			if !errors.Is(applyErr, wantErr) {
				t.Fatalf("seed=%d step=%d byzantine attack=%d ApplySignedTable() error = %v, want %v",
					seed, step, attack, applyErr, wantErr)
			}
			if !peerConfigsEqual(backend.Peers(), beforePeers) {
				t.Fatalf("seed=%d step=%d byzantine attack=%d mutated backend.Peers()", seed, step, attack)
			}
			if got := s.Status().Epoch; got != beforeEpoch {
				t.Fatalf("seed=%d step=%d byzantine attack=%d changed Epoch from %d to %d", seed, step, attack, beforeEpoch, got)
			}

		case 7, 8: // Random clock advance (Tick) + CheckLease.
			var delta time.Duration
			if rng.IntN(3) == 0 {
				delta = leaseTTL + time.Duration(1+rng.IntN(120))*time.Second
			} else {
				delta = time.Duration(1+rng.IntN(5)) * time.Minute
			}
			clk.Advance(delta)
			if _, err := s.CheckLease(); err != nil {
				t.Fatalf("seed=%d step=%d CheckLease() error: %v", seed, step, err)
			}
			checkedLease = true

		case 9: // Syncer crash & restart against the SAME SQLite database.
			prevEpoch := s.Status().Epoch
			if rng.IntN(2) == 0 {
				// Full process restart: close and reopen the SQLite file on disk.
				if err := database.Close(); err != nil {
					t.Fatalf("seed=%d step=%d database.Close() before restart error: %v", seed, step, err)
				}
				database = openEndpointDB(t, dbPath)
			}
			backend = wireguard.NewMemoryBackend()
			s, err = syncer.New(syncer.Config{
				Verifier:   verifier,
				Backend:    backend,
				DB:         database,
				SelfPubKey: selfPub,
				Now:        clk.Now,
			})
			if err != nil {
				t.Fatalf("seed=%d step=%d syncer.New(restart) error: %v", seed, step, err)
			}
			if got := s.Status().Epoch; got != prevEpoch {
				t.Fatalf("seed=%d step=%d restarted Syncer Epoch = %d, want %d", seed, step, got, prevEpoch)
			}

			// Verify older/equal epochs from deliveryPool remain rejected after restart.
			for _, candidate := range deliveryPool {
				if candidate.epoch <= prevEpoch {
					deliverEntry(step, candidate)
					break
				}
			}
		}

		checkStepInvariants(step, checkedLease)
	}
}
