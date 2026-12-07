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

package updater

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatalf("gzip.Write() error: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip.Close() error: %v", err)
	}
	return buf.Bytes()
}

func newTestOTACrypto(t *testing.T, keyID string) (*keytable.SignerV1, *keytable.Verifier) {
	t.Helper()
	signer, err := keytable.GenerateSignerV1(keyID)
	if err != nil {
		t.Fatalf("GenerateSignerV1(%q) error: %v", keyID, err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}
	return signer, verifier
}

func TestUbootDatEncodeDecodeAndCRCFallback(t *testing.T) {
	t.Parallel()

	st := UbootState{
		Version:     UbootDatVersion,
		BootCounter: 1,
		ActiveSlot:  SlotB,
	}
	raw, err := EncodeUbootDat(st)
	if err != nil {
		t.Fatalf("EncodeUbootDat(%+v) error: %v", st, err)
	}
	if len(raw) != UbootDatSize {
		t.Fatalf("len(EncodeUbootDat) = %d, want %d", len(raw), UbootDatSize)
	}
	if raw[0x000] != 0x01 || raw[0x001] != 0x01 || raw[0x002] != 0x03 {
		t.Fatalf("uboot.dat header bytes = [%#x %#x %#x], want [0x01 0x01 0x03]", raw[0], raw[1], raw[2])
	}
	for i := 3; i < 0x3FC; i++ {
		if raw[i] != 0 {
			t.Fatalf("uboot.dat padding byte at offset %#x = %#x, want 0", i, raw[i])
		}
	}
	wantCRC := crc32.ChecksumIEEE(raw[:0x3FC])
	gotCRC := binary.LittleEndian.Uint32(raw[0x3FC:0x400])
	if gotCRC != wantCRC {
		t.Fatalf("uboot.dat CRC32 = 0x%08x, want 0x%08x", gotCRC, wantCRC)
	}

	decoded, err := DecodeUbootDat(raw)
	if err != nil {
		t.Fatalf("DecodeUbootDat(valid) error: %v", err)
	}
	if decoded != st {
		t.Fatalf("DecodeUbootDat(valid) = %+v, want %+v", decoded, st)
	}

	// Single bit flip anywhere must trigger CRC mismatch.
	for _, offset := range []int{0x000, 0x001, 0x002, 0x100, 0x3FB, 0x3FC, 0x3FF} {
		corrupt := append([]byte(nil), raw...)
		corrupt[offset] ^= 0x01
		if _, err := DecodeUbootDat(corrupt); !errors.Is(err, ErrUbootCRCMismatch) {
			t.Errorf("DecodeUbootDat(flip@%#x) error = %v, want %v", offset, err, ErrUbootCRCMismatch)
		}
	}

	// Wrong length, version, or slot must fail validation.
	if _, err := DecodeUbootDat(raw[:512]); !errors.Is(err, ErrInvalidUbootDat) {
		t.Errorf("DecodeUbootDat(short) error = %v, want %v", err, ErrInvalidUbootDat)
	}
	badVer := append([]byte(nil), raw...)
	badVer[0] = 0x02
	binary.LittleEndian.PutUint32(badVer[0x3FC:], crc32.ChecksumIEEE(badVer[:0x3FC]))
	if _, err := DecodeUbootDat(badVer); !errors.Is(err, ErrInvalidUbootDat) {
		t.Errorf("DecodeUbootDat(badVersion) error = %v, want %v", err, ErrInvalidUbootDat)
	}
	badSlot := append([]byte(nil), raw...)
	badSlot[2] = 0x04
	binary.LittleEndian.PutUint32(badSlot[0x3FC:], crc32.ChecksumIEEE(badSlot[:0x3FC]))
	if _, err := DecodeUbootDat(badSlot); !errors.Is(err, ErrInvalidSlot) {
		t.Errorf("DecodeUbootDat(badSlot) error = %v, want %v", err, ErrInvalidSlot)
	}

	// SimulateUBootBoot on missing and CRC-corrupt uboot.dat must fall back to SlotA counter 0->1.
	t.Run("crc_fallback_on_missing_and_corrupt", func(t *testing.T) {
		t.Parallel()
		ubootPath := filepath.Join(t.TempDir(), "uboot.dat")

		selected, next, fallback, err := SimulateUBootBoot(ubootPath)
		if err != nil {
			t.Fatalf("SimulateUBootBoot(missing) error: %v", err)
		}
		wantNext := UbootState{Version: UbootDatVersion, BootCounter: 1, ActiveSlot: SlotA}
		if selected != SlotA || next != wantNext || !fallback {
			t.Fatalf("SimulateUBootBoot(missing) = (%v, %+v, %v), want (A, %+v, true)", selected, next, fallback, wantNext)
		}

		// Corrupt file with single bit flip and verify fallback again.
		corrupt := append([]byte(nil), raw...)
		corrupt[0x200] ^= 0x80
		if err := os.WriteFile(ubootPath, corrupt, 0o644); err != nil {
			t.Fatalf("WriteFile(corrupt) error: %v", err)
		}
		selected, next, fallback, err = SimulateUBootBoot(ubootPath)
		if err != nil {
			t.Fatalf("SimulateUBootBoot(corrupt) error: %v", err)
		}
		if selected != SlotA || next != wantNext || !fallback {
			t.Fatalf("SimulateUBootBoot(corrupt) = (%v, %+v, %v), want (A, %+v, true)", selected, next, fallback, wantNext)
		}

		persisted, err := ReadUbootDat(ubootPath)
		if err != nil {
			t.Fatalf("ReadUbootDat(after fallback) error: %v", err)
		}
		if persisted != wantNext {
			t.Errorf("persisted state = %+v, want %+v", persisted, wantNext)
		}
	})

	t.Run("slot_methods_and_cmdline_parser", func(t *testing.T) {
		t.Parallel()
		if SlotA.Other() != SlotB || SlotB.Other() != SlotA || Slot(9).Other() != 0 {
			t.Errorf("Slot.Other() unexpected values: A=%v B=%v invalid=%v", SlotA.Other(), SlotB.Other(), Slot(9).Other())
		}
		if SlotA.String() != "A" || SlotB.String() != "B" || Slot(7).String() != "Slot(7)" {
			t.Errorf("Slot.String() unexpected values: A=%q B=%q 7=%q", SlotA.String(), SlotB.String(), Slot(7).String())
		}

		cases := []struct {
			name       string
			cmdline    string
			wantSlot   Slot
			wantPrefix string
			wantErr    bool
		}{
			{
				name:       "mmc_slot_a",
				cmdline:    "console=tty1 root=/dev/mmcblk0p2 rootfstype=ext4 ro rootwait",
				wantSlot:   SlotA,
				wantPrefix: "/dev/mmcblk0p",
			},
			{
				name:       "usb_slot_b",
				cmdline:    "console=tty1 root=/dev/sda3 rootfstype=ext4 ro",
				wantSlot:   SlotB,
				wantPrefix: "/dev/sda",
			},
			{
				name:       "last_root_wins",
				cmdline:    "root=/dev/mmcblk0p2 root=/dev/mmcblk0p3 ro",
				wantSlot:   SlotB,
				wantPrefix: "/dev/mmcblk0p",
			},
			{
				name:    "missing_root",
				cmdline: "console=tty1 ro quiet",
				wantErr: true,
			},
			{
				name:    "unexpanded_dev_root",
				cmdline: "root=/dev/root ro",
				wantErr: true,
			},
			{
				name:    "boot_partition_invalid",
				cmdline: "root=/dev/mmcblk0p1 ro",
				wantErr: true,
			},
			{
				name:    "data_partition_invalid",
				cmdline: "root=/dev/mmcblk0p4 ro",
				wantErr: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotSlot, gotPrefix, err := ParseActiveSlotFromCmdline(tc.cmdline)
				if (err != nil) != tc.wantErr {
					t.Fatalf("ParseActiveSlotFromCmdline(%q) error = %v, wantErr %v", tc.cmdline, err, tc.wantErr)
				}
				if tc.wantErr {
					return
				}
				if gotSlot != tc.wantSlot || gotPrefix != tc.wantPrefix {
					t.Errorf("ParseActiveSlotFromCmdline(%q) = (%v, %q), want (%v, %q)", tc.cmdline, gotSlot, gotPrefix, tc.wantSlot, tc.wantPrefix)
				}
			})
		}
	})
}

func TestABUpdateHappyPathAndConfirmBoot(t *testing.T) {
	t.Parallel()

	signer, verifier := newTestOTACrypto(t, "ota-ab-happy-v1")
	dir := t.TempDir()
	slotAPath := filepath.Join(dir, "slotA.img")
	slotBPath := filepath.Join(dir, "slotB.img")
	ubootPath := filepath.Join(dir, "uboot.dat")

	slotAOrig := bytes.Repeat([]byte("SLOT-A-GOOD-V1-"), 512)
	slotBOrig := bytes.Repeat([]byte("SLOT-B-OLD-"), 256)
	if err := os.WriteFile(slotAPath, slotAOrig, 0o600); err != nil {
		t.Fatalf("WriteFile(slotA) error: %v", err)
	}
	if err := os.WriteFile(slotBPath, slotBOrig, 0o600); err != nil {
		t.Fatalf("WriteFile(slotB) error: %v", err)
	}
	if err := WriteUbootDatAtomic(ubootPath, UbootState{Version: UbootDatVersion, BootCounter: 0, ActiveSlot: SlotA}); err != nil {
		t.Fatalf("WriteUbootDatAtomic(init) error: %v", err)
	}

	newRootfs := bytes.Repeat([]byte("SLOT-B-NEW-VERIFIED-V2-"), 1024)
	gzRootfs := gzipBytes(t, newRootfs)
	manifest, err := SignReleaseManifest(signer, "v2.0.0", "rcn-os-rootfs.ext4.gz", gzRootfs)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}

	var remountEvents []string
	targetSlot, err := ApplySignedABUpdate(t.Context(), ABFlashConfig{
		Verifier:      verifier,
		ActiveSlot:    SlotA,
		SlotAPath:     slotAPath,
		SlotBPath:     slotBPath,
		UbootDatPath:  ubootPath,
		MaxImageBytes: int64(len(newRootfs) + 1024),
		RemountBootRW: func() error {
			remountEvents = append(remountEvents, "rw")
			return nil
		},
		RemountBootRO: func() error {
			remountEvents = append(remountEvents, "ro")
			return nil
		},
	}, manifest, gzRootfs)
	if err != nil {
		t.Fatalf("ApplySignedABUpdate() error: %v", err)
	}
	if targetSlot != SlotB {
		t.Fatalf("ApplySignedABUpdate() targetSlot = %v, want %v", targetSlot, SlotB)
	}
	if len(remountEvents) != 2 || remountEvents[0] != "rw" || remountEvents[1] != "ro" {
		t.Errorf("remount events = %v, want [rw ro]", remountEvents)
	}

	// Active SlotA must be untouched; SlotB must match decompressed rootfs.
	gotA, err := os.ReadFile(slotAPath)
	if err != nil {
		t.Fatalf("ReadFile(slotA) error: %v", err)
	}
	if !bytes.Equal(gotA, slotAOrig) {
		t.Fatalf("active slot A was modified during update")
	}
	gotB, err := os.ReadFile(slotBPath)
	if err != nil {
		t.Fatalf("ReadFile(slotB) error: %v", err)
	}
	if !bytes.Equal(gotB, newRootfs) {
		t.Fatalf("target slot B bytes mismatch (got %d bytes, want %d)", len(gotB), len(newRootfs))
	}

	// Simulate U-Boot boot -> boots SlotB with BootCounter = 1.
	selected, afterBoot, crcFallback, err := SimulateUBootBoot(ubootPath)
	if err != nil {
		t.Fatalf("SimulateUBootBoot() error: %v", err)
	}
	if selected != SlotB || crcFallback || afterBoot != (UbootState{Version: 1, BootCounter: 1, ActiveSlot: SlotB}) {
		t.Fatalf("SimulateUBootBoot() = (%v, %+v, %v), want (B, {1 1 B}, false)", selected, afterBoot, crcFallback)
	}

	// ConfirmBoot resets BootCounter from 1 -> 0.
	confirmCalls := 0
	if err := ConfirmBoot(ubootPath,
		func() error { confirmCalls++; return nil },
		func() error { confirmCalls++; return nil },
	); err != nil {
		t.Fatalf("ConfirmBoot(counter=1) error: %v", err)
	}
	if confirmCalls != 2 {
		t.Errorf("ConfirmBoot(counter=1) remount calls = %d, want 2", confirmCalls)
	}
	confirmed, err := ReadUbootDat(ubootPath)
	if err != nil {
		t.Fatalf("ReadUbootDat(confirmed) error: %v", err)
	}
	if confirmed != (UbootState{Version: 1, BootCounter: 0, ActiveSlot: SlotB}) {
		t.Fatalf("confirmed state = %+v, want {1 0 B}", confirmed)
	}

	// Second ConfirmBoot when counter is already 0 must be a no-op (zero remounts/writes).
	confirmCalls = 0
	if err := ConfirmBoot(ubootPath,
		func() error { confirmCalls++; return nil },
		func() error { confirmCalls++; return nil },
	); err != nil {
		t.Fatalf("ConfirmBoot(counter=0) error: %v", err)
	}
	if confirmCalls != 0 {
		t.Errorf("ConfirmBoot(counter=0) remount calls = %d, want 0", confirmCalls)
	}

	// Gzip bomb exceeding MaxImageBytes must fail cleanly without touching active slot or uboot.dat.
	bombPayload := bytes.Repeat([]byte("A"), 64<<10)
	gzBomb := gzipBytes(t, bombPayload)
	bombManifest, err := SignReleaseManifest(signer, "v2.1.0", "bomb.ext4.gz", gzBomb)
	if err != nil {
		t.Fatalf("SignReleaseManifest(bomb) error: %v", err)
	}
	if _, err := ApplySignedABUpdate(t.Context(), ABFlashConfig{
		Verifier:      verifier,
		ActiveSlot:    SlotB,
		SlotAPath:     slotAPath,
		SlotBPath:     slotBPath,
		UbootDatPath:  ubootPath,
		MaxImageBytes: 4096,
	}, bombManifest, gzBomb); !errors.Is(err, ErrImageTooLarge) {
		t.Fatalf("ApplySignedABUpdate(gzip bomb) error = %v, want %v", err, ErrImageTooLarge)
	}
	afterBomb, err := ReadUbootDat(ubootPath)
	if err != nil {
		t.Fatalf("ReadUbootDat(after bomb) error: %v", err)
	}
	if afterBomb != confirmed {
		t.Errorf("uboot.dat changed after gzip bomb: got %+v, want %+v", afterBomb, confirmed)
	}
}

func TestABUpdateMidFlashPowerCutPreservesActiveSlot(t *testing.T) {
	t.Parallel()

	signer, verifier := newTestOTACrypto(t, "ota-ab-powercut-v1")

	t.Run("truncated_gzip_mid_flash_never_flips_uboot_or_active_slot", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		slotAPath := filepath.Join(dir, "slotA.img")
		slotBPath := filepath.Join(dir, "slotB.img")
		ubootPath := filepath.Join(dir, "uboot.dat")

		slotAOrig := bytes.Repeat([]byte("ACTIVE-GOOD-SLOT-A-"), 512)
		if err := os.WriteFile(slotAPath, slotAOrig, 0o600); err != nil {
			t.Fatalf("WriteFile(slotA) error: %v", err)
		}
		if err := os.WriteFile(slotBPath, []byte("old-slot-b"), 0o600); err != nil {
			t.Fatalf("WriteFile(slotB) error: %v", err)
		}
		initState := UbootState{Version: UbootDatVersion, BootCounter: 0, ActiveSlot: SlotA}
		if err := WriteUbootDatAtomic(ubootPath, initState); err != nil {
			t.Fatalf("WriteUbootDatAtomic() error: %v", err)
		}

		// Build a valid gzip stream and truncate it mid-stream, then sign the truncated
		// bytes so VerifyReleaseManifest passes and the failure happens during flashing.
		fullGz := gzipBytes(t, bytes.Repeat([]byte("NEW-ROOTFS-DATA-0123456789ABCDEF"), 4096))
		truncatedGz := fullGz[:len(fullGz)/2]
		manifest, err := SignReleaseManifest(signer, "v2.0.1-trunc", "rootfs.ext4.gz", truncatedGz)
		if err != nil {
			t.Fatalf("SignReleaseManifest(truncated) error: %v", err)
		}

		remounted := false
		_, err = ApplySignedABUpdate(t.Context(), ABFlashConfig{
			Verifier:      verifier,
			ActiveSlot:    SlotA,
			SlotAPath:     slotAPath,
			SlotBPath:     slotBPath,
			UbootDatPath:  ubootPath,
			RemountBootRW: func() error { remounted = true; return nil },
		}, manifest, truncatedGz)
		if err == nil {
			t.Fatalf("ApplySignedABUpdate(truncated gzip) = nil, want error")
		}
		if remounted {
			t.Errorf("RemountBootRW was called despite mid-flash error")
		}

		gotA, err := os.ReadFile(slotAPath)
		if err != nil {
			t.Fatalf("ReadFile(slotA) error: %v", err)
		}
		if !bytes.Equal(gotA, slotAOrig) {
			t.Fatalf("active slot A modified after mid-flash abort")
		}
		gotState, err := ReadUbootDat(ubootPath)
		if err != nil {
			t.Fatalf("ReadUbootDat() error: %v", err)
		}
		if gotState != initState {
			t.Fatalf("uboot.dat = %+v, want unchanged %+v", gotState, initState)
		}
	})

	t.Run("tampered_signature_rejected_before_touching_either_slot", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		slotAPath := filepath.Join(dir, "slotA.img")
		slotBPath := filepath.Join(dir, "slotB.img")
		ubootPath := filepath.Join(dir, "uboot.dat")

		slotAOrig := []byte("slot-a-intact")
		slotBOrig := []byte("slot-b-intact")
		if err := os.WriteFile(slotAPath, slotAOrig, 0o600); err != nil {
			t.Fatalf("WriteFile(slotA) error: %v", err)
		}
		if err := os.WriteFile(slotBPath, slotBOrig, 0o600); err != nil {
			t.Fatalf("WriteFile(slotB) error: %v", err)
		}
		initState := UbootState{Version: UbootDatVersion, BootCounter: 0, ActiveSlot: SlotA}
		if err := WriteUbootDatAtomic(ubootPath, initState); err != nil {
			t.Fatalf("WriteUbootDatAtomic() error: %v", err)
		}

		gz := gzipBytes(t, []byte("rootfs-v2"))
		manifest, err := SignReleaseManifest(signer, "v2.0.2", "rootfs.ext4.gz", gz)
		if err != nil {
			t.Fatalf("SignReleaseManifest() error: %v", err)
		}
		tampered := append([]byte(nil), gz...)
		tampered[len(tampered)-1] ^= 0xFF

		if _, err := ApplySignedABUpdate(t.Context(), ABFlashConfig{
			Verifier:     verifier,
			ActiveSlot:   SlotA,
			SlotAPath:    slotAPath,
			SlotBPath:    slotBPath,
			UbootDatPath: ubootPath,
		}, manifest, tampered); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("ApplySignedABUpdate(tampered) error = %v, want %v", err, ErrHashMismatch)
		}

		gotB, err := os.ReadFile(slotBPath)
		if err != nil {
			t.Fatalf("ReadFile(slotB) error: %v", err)
		}
		if !bytes.Equal(gotB, slotBOrig) {
			t.Fatalf("slot B was touched despite signature/hash rejection")
		}
	})
}

func TestABUpdateBadNewSlotAutoRollsBackAfterTwoBoots(t *testing.T) {
	t.Parallel()

	signer, verifier := newTestOTACrypto(t, "ota-ab-rollback-v1")
	dir := t.TempDir()
	slotAPath := filepath.Join(dir, "slotA.img")
	slotBPath := filepath.Join(dir, "slotB.img")
	ubootPath := filepath.Join(dir, "uboot.dat")

	goodSlotA := bytes.Repeat([]byte("KNOWN-GOOD-SLOT-A-"), 256)
	if err := os.WriteFile(slotAPath, goodSlotA, 0o600); err != nil {
		t.Fatalf("WriteFile(slotA) error: %v", err)
	}
	if err := WriteUbootDatAtomic(ubootPath, UbootState{Version: UbootDatVersion, BootCounter: 0, ActiveSlot: SlotA}); err != nil {
		t.Fatalf("WriteUbootDatAtomic() error: %v", err)
	}

	// Flash a verified-signature image into SlotB whose app crashes before ConfirmBoot.
	badSlotB := bytes.Repeat([]byte("BROKEN-APP-SLOT-B-"), 256)
	gzBad := gzipBytes(t, badSlotB)
	manifest, err := SignReleaseManifest(signer, "v2.0.0-broken", "rootfs.ext4.gz", gzBad)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}

	targetSlot, err := ApplySignedABUpdate(t.Context(), ABFlashConfig{
		Verifier:     verifier,
		ActiveSlot:   SlotA,
		SlotAPath:    slotAPath,
		SlotBPath:    slotBPath,
		UbootDatPath: ubootPath,
	}, manifest, gzBad)
	if err != nil {
		t.Fatalf("ApplySignedABUpdate() error: %v", err)
	}
	if targetSlot != SlotB {
		t.Fatalf("targetSlot = %v, want %v", targetSlot, SlotB)
	}

	// Boot 1 -> SlotB (counter = 1), app fails to confirm boot.
	sel1, st1, fb1, err := SimulateUBootBoot(ubootPath)
	if err != nil {
		t.Fatalf("Boot 1 SimulateUBootBoot() error: %v", err)
	}
	if sel1 != SlotB || st1 != (UbootState{Version: 1, BootCounter: 1, ActiveSlot: SlotB}) || fb1 {
		t.Fatalf("Boot 1 = (%v, %+v, %v), want (B, {1 1 B}, false)", sel1, st1, fb1)
	}

	// Boot 2 -> SlotB (counter = 2), app fails to confirm boot again.
	sel2, st2, fb2, err := SimulateUBootBoot(ubootPath)
	if err != nil {
		t.Fatalf("Boot 2 SimulateUBootBoot() error: %v", err)
	}
	if sel2 != SlotB || st2 != (UbootState{Version: 1, BootCounter: 2, ActiveSlot: SlotB}) || fb2 {
		t.Fatalf("Boot 2 = (%v, %+v, %v), want (B, {1 2 B}, false)", sel2, st2, fb2)
	}

	// Boot 3 -> U-Boot hits BootLimit (2) and automatically rolls back to SlotA (counter = 0).
	sel3, st3, fb3, err := SimulateUBootBoot(ubootPath)
	if err != nil {
		t.Fatalf("Boot 3 SimulateUBootBoot() error: %v", err)
	}
	if sel3 != SlotA || st3 != (UbootState{Version: 1, BootCounter: 0, ActiveSlot: SlotA}) || fb3 {
		t.Fatalf("Boot 3 = (%v, %+v, %v), want (A, {1 0 A}, false)", sel3, st3, fb3)
	}

	// Verify SlotA rootfs bytes are completely intact.
	gotA, err := os.ReadFile(slotAPath)
	if err != nil {
		t.Fatalf("ReadFile(slotA) error: %v", err)
	}
	if !bytes.Equal(gotA, goodSlotA) {
		t.Fatalf("SlotA rootfs corrupted after rollback")
	}
}

func TestGenerativeABUpdateAndPowerLoss(t *testing.T) {
	t.Parallel()

	seed := genSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x517cc1b727220a95))

	signer, verifier := newTestOTACrypto(t, "ota-gen-ab-v1")
	dir := t.TempDir()
	slotPaths := map[Slot]string{
		SlotA: filepath.Join(dir, "slotA.img"),
		SlotB: filepath.Join(dir, "slotB.img"),
	}
	ubootPath := filepath.Join(dir, "uboot.dat")

	type slotModel struct {
		good bool
		data []byte
	}
	initGoodA := []byte("GEN-INIT-GOOD-SLOT-A")
	slots := map[Slot]slotModel{
		SlotA: {good: true, data: initGoodA},
		SlotB: {good: false, data: []byte("uninitialized")},
	}
	if err := os.WriteFile(slotPaths[SlotA], slots[SlotA].data, 0o600); err != nil {
		t.Fatalf("seed=%d WriteFile(slotA) error: %v", seed, err)
	}
	if err := os.WriteFile(slotPaths[SlotB], slots[SlotB].data, 0o600); err != nil {
		t.Fatalf("seed=%d WriteFile(slotB) error: %v", seed, err)
	}
	if err := WriteUbootDatAtomic(ubootPath, UbootState{Version: UbootDatVersion, BootCounter: 0, ActiveSlot: SlotA}); err != nil {
		t.Fatalf("seed=%d WriteUbootDatAtomic(init) error: %v", seed, err)
	}

	runningSlot := SlotA

	assertGoodSlotsIntact := func(step int) {
		t.Helper()
		anyGood := false
		for _, s := range []Slot{SlotA, SlotB} {
			if !slots[s].good {
				continue
			}
			anyGood = true
			got, err := os.ReadFile(slotPaths[s])
			if err != nil {
				t.Fatalf("seed=%d step=%d ReadFile(slot %v) error: %v", seed, step, s, err)
			}
			if !bytes.Equal(got, slots[s].data) {
				t.Fatalf("seed=%d step=%d good slot %v corrupted on disk", seed, step, s)
			}
		}
		if !anyGood {
			t.Fatalf("seed=%d step=%d invariant violated: neither slot is good", seed, step)
		}
	}

	recoverToGoodSlot := func(step int) {
		t.Helper()
		for attempt := 1; attempt <= 3; attempt++ {
			sel, _, _, err := SimulateUBootBoot(ubootPath)
			if err != nil {
				t.Fatalf("seed=%d step=%d recovery boot %d error: %v", seed, step, attempt, err)
			}
			runningSlot = sel
			if slots[runningSlot].good {
				if err := ConfirmBoot(ubootPath, nil, nil); err != nil {
					t.Fatalf("seed=%d step=%d recovery ConfirmBoot() error: %v", seed, step, err)
				}
				return
			}
		}
		t.Fatalf("seed=%d step=%d failed to recover to a good slot within 3 reboots (last slot=%v)", seed, step, runningSlot)
	}

	const steps = 100
	for step := range steps {
		assertGoodSlotsIntact(step)

		// If currently running a bad slot, only reboot recovery can happen (bad app never runs updater).
		if !slots[runningSlot].good {
			recoverToGoodSlot(step)
			continue
		}

		action := rng.IntN(6)
		switch action {
		case 0: // Valid signed OTA with a good image
			payload := make([]byte, 256+rng.IntN(2048))
			for i := range payload {
				payload[i] = byte(rng.Uint32())
			}
			gz := gzipBytes(t, payload)
			manifest, err := SignReleaseManifest(signer, fmt.Sprintf("v1.0.%d", step), "rootfs.ext4.gz", gz)
			if err != nil {
				t.Fatalf("seed=%d step=%d SignReleaseManifest(good) error: %v", seed, step, err)
			}
			activeBefore := append([]byte(nil), slots[runningSlot].data...)
			target, err := ApplySignedABUpdate(t.Context(), ABFlashConfig{
				Verifier:     verifier,
				ActiveSlot:   runningSlot,
				SlotAPath:    slotPaths[SlotA],
				SlotBPath:    slotPaths[SlotB],
				UbootDatPath: ubootPath,
			}, manifest, gz)
			if err != nil {
				t.Fatalf("seed=%d step=%d ApplySignedABUpdate(good) error: %v", seed, step, err)
			}
			if target != runningSlot.Other() {
				t.Fatalf("seed=%d step=%d target = %v, want %v", seed, step, target, runningSlot.Other())
			}
			slots[target] = slotModel{good: true, data: payload}
			gotActive, err := os.ReadFile(slotPaths[runningSlot])
			if err != nil || !bytes.Equal(gotActive, activeBefore) {
				t.Fatalf("seed=%d step=%d active slot %v altered by good OTA", seed, step, runningSlot)
			}

		case 1: // Valid signed OTA with a bad (unconfirming) app
			payload := make([]byte, 256+rng.IntN(1024))
			for i := range payload {
				payload[i] = byte(rng.Uint32())
			}
			gz := gzipBytes(t, payload)
			manifest, err := SignReleaseManifest(signer, fmt.Sprintf("v1.bad.%d", step), "rootfs.ext4.gz", gz)
			if err != nil {
				t.Fatalf("seed=%d step=%d SignReleaseManifest(bad) error: %v", seed, step, err)
			}
			target, err := ApplySignedABUpdate(t.Context(), ABFlashConfig{
				Verifier:     verifier,
				ActiveSlot:   runningSlot,
				SlotAPath:    slotPaths[SlotA],
				SlotBPath:    slotPaths[SlotB],
				UbootDatPath: ubootPath,
			}, manifest, gz)
			if err != nil {
				t.Fatalf("seed=%d step=%d ApplySignedABUpdate(bad) error: %v", seed, step, err)
			}
			slots[target] = slotModel{good: false, data: payload}

		case 2: // Tampered OTA must fail without modifying active slot or uboot.dat
			beforeUboot, err := os.ReadFile(ubootPath)
			if err != nil {
				t.Fatalf("seed=%d step=%d ReadFile(uboot) error: %v", seed, step, err)
			}
			gz := gzipBytes(t, []byte(fmt.Sprintf("tamper-%d", step)))
			manifest, err := SignReleaseManifest(signer, fmt.Sprintf("v1.tamper.%d", step), "rootfs.ext4.gz", gz)
			if err != nil {
				t.Fatalf("seed=%d step=%d SignReleaseManifest(tamper) error: %v", seed, step, err)
			}
			tampered := append([]byte(nil), gz...)
			tampered[rng.IntN(len(tampered))] ^= 0x01
			if _, err := ApplySignedABUpdate(t.Context(), ABFlashConfig{
				Verifier:     verifier,
				ActiveSlot:   runningSlot,
				SlotAPath:    slotPaths[SlotA],
				SlotBPath:    slotPaths[SlotB],
				UbootDatPath: ubootPath,
			}, manifest, tampered); err == nil {
				t.Fatalf("seed=%d step=%d ApplySignedABUpdate(tampered) = nil, want error", seed, step)
			}
			afterUboot, err := os.ReadFile(ubootPath)
			if err != nil || !bytes.Equal(beforeUboot, afterUboot) {
				t.Fatalf("seed=%d step=%d uboot.dat modified on tampered OTA", seed, step)
			}

		case 3: // Mid-flash power cut (signed truncated gzip) must fail and preserve active slot + uboot.dat
			beforeUboot, err := os.ReadFile(ubootPath)
			if err != nil {
				t.Fatalf("seed=%d step=%d ReadFile(uboot) error: %v", seed, step, err)
			}
			fullGz := gzipBytes(t, bytes.Repeat([]byte("CUT-PAYLOAD-"), 512))
			truncGz := fullGz[:10+rng.IntN(len(fullGz)-15)]
			manifest, err := SignReleaseManifest(signer, fmt.Sprintf("v1.cut.%d", step), "rootfs.ext4.gz", truncGz)
			if err != nil {
				t.Fatalf("seed=%d step=%d SignReleaseManifest(cut) error: %v", seed, step, err)
			}
			if _, err := ApplySignedABUpdate(t.Context(), ABFlashConfig{
				Verifier:     verifier,
				ActiveSlot:   runningSlot,
				SlotAPath:    slotPaths[SlotA],
				SlotBPath:    slotPaths[SlotB],
				UbootDatPath: ubootPath,
			}, manifest, truncGz); err == nil {
				t.Fatalf("seed=%d step=%d ApplySignedABUpdate(mid-flash cut) = nil, want error", seed, step)
			}
			// Inactive slot may contain partial bytes, so mark inactive as not good.
			slots[runningSlot.Other()] = slotModel{good: false}
			afterUboot, err := os.ReadFile(ubootPath)
			if err != nil || !bytes.Equal(beforeUboot, afterUboot) {
				t.Fatalf("seed=%d step=%d uboot.dat modified on mid-flash cut", seed, step)
			}

		case 4: // Corrupt uboot.dat on SD card, then verify recovery within <= 3 reboots
			corruptLen := rng.IntN(UbootDatSize + 16)
			corruptBytes := make([]byte, corruptLen)
			for i := range corruptBytes {
				corruptBytes[i] = byte(rng.Uint32())
			}
			if err := os.WriteFile(ubootPath, corruptBytes, 0o644); err != nil {
				t.Fatalf("seed=%d step=%d WriteFile(corrupt uboot) error: %v", seed, step, err)
			}
			recoverToGoodSlot(step)

		case 5: // Reboot (and optionally confirm boot if healthy)
			sel, _, _, err := SimulateUBootBoot(ubootPath)
			if err != nil {
				t.Fatalf("seed=%d step=%d SimulateUBootBoot() error: %v", seed, step, err)
			}
			runningSlot = sel
			if slots[runningSlot].good && rng.IntN(3) != 0 {
				if err := ConfirmBoot(ubootPath, nil, nil); err != nil {
					t.Fatalf("seed=%d step=%d ConfirmBoot() error: %v", seed, step, err)
				}
			}
		}
	}

	assertGoodSlotsIntact(steps)
	if !slots[runningSlot].good {
		recoverToGoodSlot(steps)
	}
	assertGoodSlotsIntact(steps + 1)
}

func FuzzDecodeUbootDat(f *testing.F) {
	validA, err := EncodeUbootDat(UbootState{Version: UbootDatVersion, BootCounter: 0, ActiveSlot: SlotA})
	if err != nil {
		f.Fatalf("EncodeUbootDat(A) error: %v", err)
	}
	validB, err := EncodeUbootDat(UbootState{Version: UbootDatVersion, BootCounter: 2, ActiveSlot: SlotB})
	if err != nil {
		f.Fatalf("EncodeUbootDat(B) error: %v", err)
	}
	flipped := append([]byte(nil), validA...)
	flipped[0x100] ^= 0x01

	f.Add(validA)
	f.Add(validB)
	f.Add(flipped)
	f.Add(make([]byte, UbootDatSize))
	f.Add([]byte{})
	f.Add([]byte{1, 0, 2})

	f.Fuzz(func(t *testing.T, raw []byte) {
		st, decErr := DecodeUbootDat(raw)
		if decErr != nil {
			return
		}
		if len(raw) != UbootDatSize {
			t.Fatalf("DecodeUbootDat accepted len=%d, want %d", len(raw), UbootDatSize)
		}
		if st.Version != UbootDatVersion {
			t.Fatalf("DecodeUbootDat accepted version=%d, want %d", st.Version, UbootDatVersion)
		}
		if !st.ActiveSlot.Valid() {
			t.Fatalf("DecodeUbootDat accepted invalid slot=%d", uint8(st.ActiveSlot))
		}
		reEncoded, encErr := EncodeUbootDat(st)
		if encErr != nil {
			t.Fatalf("EncodeUbootDat(%+v) error: %v", st, encErr)
		}
		roundTrip, rtErr := DecodeUbootDat(reEncoded)
		if rtErr != nil {
			t.Fatalf("DecodeUbootDat(reEncoded) error: %v", rtErr)
		}
		if roundTrip != st {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", roundTrip, st)
		}
	})
}

func TestResolveLiveABFlashConfig(t *testing.T) {
	t.Parallel()

	_, verifier := newTestOTACrypto(t, "ota-resolve-live-v1")
	dir := t.TempDir()
	cmdlinePath := filepath.Join(dir, "cmdline")
	if err := os.WriteFile(cmdlinePath, []byte("console=tty1 root=/dev/mmcblk0p2 rootfstype=ext4 ro rootwait\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(cmdline) error: %v", err)
	}
	ubootPath := filepath.Join(dir, "uboot.dat")

	cfg, err := ResolveLiveABFlashConfig(cmdlinePath, ubootPath, verifier, nil, nil)
	if err != nil {
		t.Fatalf("ResolveLiveABFlashConfig() error: %v", err)
	}
	if cfg.ActiveSlot != SlotA || cfg.SlotAPath != "/dev/mmcblk0p2" || cfg.SlotBPath != "/dev/mmcblk0p3" || cfg.UbootDatPath != ubootPath {
		t.Fatalf("ResolveLiveABFlashConfig() = %+v, want SlotA /dev/mmcblk0p2 /dev/mmcblk0p3 %q", cfg, ubootPath)
	}
}

func TestCheckAndApplyABRelease_EndToEnd(t *testing.T) {
	t.Parallel()

	signer, verifier := newTestOTACrypto(t, "ota-ab-e2e-v1")
	dir := t.TempDir()
	slotAPath := filepath.Join(dir, "slotA.img")
	slotBPath := filepath.Join(dir, "slotB.img")
	ubootPath := filepath.Join(dir, "uboot.dat")

	slotAOrig := bytes.Repeat([]byte("ACTIVE-SLOT-A-V1.0.0-"), 512)
	slotBOrig := bytes.Repeat([]byte("INACTIVE-SLOT-B-OLD-"), 256)
	if err := os.WriteFile(slotAPath, slotAOrig, 0o600); err != nil {
		t.Fatalf("WriteFile(slotA) error: %v", err)
	}
	if err := os.WriteFile(slotBPath, slotBOrig, 0o600); err != nil {
		t.Fatalf("WriteFile(slotB) error: %v", err)
	}
	initState := UbootState{Version: UbootDatVersion, BootCounter: 0, ActiveSlot: SlotA}
	if err := WriteUbootDatAtomic(ubootPath, initState); err != nil {
		t.Fatalf("WriteUbootDatAtomic(init) error: %v", err)
	}

	newRootfs := bytes.Repeat([]byte("ALPINE-3.24-EXT4-ROOTFS-V2.5.0-"), 2048)
	gzRootfs := gzipBytes(t, newRootfs)
	validManifest, err := SignReleaseManifest(signer, "v2.5.0", "rcn_os_update.img.gz", gzRootfs)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}
	validManifestJSON, err := json.Marshal(validManifest)
	if err != nil {
		t.Fatalf("json.Marshal(manifest) error: %v", err)
	}

	var (
		wrongAssetHits  atomic.Int32
		updateAssetHits atomic.Int32
		manifestPayload atomic.Value
		srv             *httptest.Server
	)
	manifestPayload.Store(validManifestJSON)

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		resp := GithubReleaseResult{
			Name:    "RCN OS v2.5.0",
			TagName: "v2.5.0",
			Assets: []GithubAsset{
				{Name: "rcn_os.img.gz", BrowserDownloadUrl: srv.URL + "/assets/rcn_os.img.gz"},
				{Name: "rcn_os.img.gz.sha256", BrowserDownloadUrl: srv.URL + "/assets/rcn_os.img.gz.sha256"},
				{Name: "rcn_os_update.img.gz", BrowserDownloadUrl: srv.URL + "/assets/rcn_os_update.img.gz"},
				{Name: "rcn_os_update.img.gz.sha256", BrowserDownloadUrl: srv.URL + "/assets/rcn_os_update.img.gz.sha256"},
				{Name: "release-manifest.json", BrowserDownloadUrl: srv.URL + "/assets/release-manifest.json"},
			},
		}
		_ = json.NewEncoder(w).Encode(resp) // Test fixture response writer.
	})
	mux.HandleFunc("/assets/rcn_os.img.gz", func(w http.ResponseWriter, r *http.Request) {
		wrongAssetHits.Add(1)
		_, _ = w.Write([]byte("full-disk-image-must-not-be-downloaded")) // Test fixture response writer.
	})
	mux.HandleFunc("/assets/rcn_os.img.gz.sha256", func(w http.ResponseWriter, r *http.Request) {
		wrongAssetHits.Add(1)
		_, _ = w.Write([]byte("sha256")) // Test fixture response writer.
	})
	mux.HandleFunc("/assets/rcn_os_update.img.gz.sha256", func(w http.ResponseWriter, r *http.Request) {
		wrongAssetHits.Add(1)
		_, _ = w.Write([]byte("sha256")) // Test fixture response writer.
	})
	mux.HandleFunc("/assets/rcn_os_update.img.gz", func(w http.ResponseWriter, r *http.Request) {
		updateAssetHits.Add(1)
		_, _ = w.Write(gzRootfs) // Test fixture response writer.
	})
	mux.HandleFunc("/assets/release-manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(manifestPayload.Load().([]byte)) // Test fixture response writer.
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	var (
		remountEvents []string
		appliedVers   []string
	)
	cfg := Config{
		ReleaseURL:     srv.URL + "/releases/latest",
		ArtifactName:   "rcn_os_update.img.gz",
		CurrentVersion: "v1.0.0",
		Verifier:       verifier,
		Client:         srv.Client(),
		AutoApply:      true,
		ABFlash: ABFlashConfig{
			ActiveSlot:   SlotA,
			SlotAPath:    slotAPath,
			SlotBPath:    slotBPath,
			UbootDatPath: ubootPath,
			RemountBootRW: func() error {
				remountEvents = append(remountEvents, "rw")
				return nil
			},
			RemountBootRO: func() error {
				remountEvents = append(remountEvents, "ro")
				return nil
			},
		},
		OnApplied: func(version string) {
			appliedVers = append(appliedVers, version)
		},
	}

	gotManifest, targetSlot, applied, err := CheckAndApplyABRelease(t.Context(), cfg, "")
	if err != nil {
		t.Fatalf("CheckAndApplyABRelease() error: %v", err)
	}
	if !applied || targetSlot != SlotB || gotManifest.Version != "v2.5.0" {
		t.Fatalf("CheckAndApplyABRelease() = (%+v, %v, %v), want (v2.5.0, SlotB, true)", gotManifest, targetSlot, applied)
	}
	if wrongAssetHits.Load() != 0 || updateAssetHits.Load() != 1 {
		t.Fatalf("asset download counts wrong=%d update=%d, want 0 and 1", wrongAssetHits.Load(), updateAssetHits.Load())
	}
	if len(remountEvents) != 2 || remountEvents[0] != "rw" || remountEvents[1] != "ro" {
		t.Errorf("remount events = %v, want [rw ro]", remountEvents)
	}
	if len(appliedVers) != 1 || appliedVers[0] != "v2.5.0" {
		t.Errorf("OnApplied versions = %v, want [v2.5.0]", appliedVers)
	}

	// Active Slot A must be untouched; inactive Slot B must contain exact decompressed rootfs.
	gotA, err := os.ReadFile(slotAPath)
	if err != nil {
		t.Fatalf("ReadFile(slotA) error: %v", err)
	}
	if !bytes.Equal(gotA, slotAOrig) {
		t.Fatalf("active slot A was modified during CheckAndApplyABRelease")
	}
	gotB, err := os.ReadFile(slotBPath)
	if err != nil {
		t.Fatalf("ReadFile(slotB) error: %v", err)
	}
	if !bytes.Equal(gotB, newRootfs) {
		t.Fatalf("target slot B content mismatch (got %d bytes, want %d)", len(gotB), len(newRootfs))
	}

	// uboot.dat must flip ActiveSlot to SlotB with BootCounter = 0.
	gotUboot, err := ReadUbootDat(ubootPath)
	if err != nil {
		t.Fatalf("ReadUbootDat() error: %v", err)
	}
	wantUboot := UbootState{Version: UbootDatVersion, BootCounter: 0, ActiveSlot: SlotB}
	if gotUboot != wantUboot {
		t.Fatalf("uboot.dat = %+v, want %+v", gotUboot, wantUboot)
	}

	// Calling again with lastAppliedVersion == "v2.5.0" must skip without downloading or re-flashing.
	_, skipSlot, skipApplied, err := CheckAndApplyABRelease(t.Context(), cfg, "v2.5.0")
	if err != nil {
		t.Fatalf("CheckAndApplyABRelease(lastApplied) error: %v", err)
	}
	if skipApplied || skipSlot != 0 {
		t.Errorf("CheckAndApplyABRelease(lastApplied) = (slot=%v, applied=%v), want (0, false)", skipSlot, skipApplied)
	}
	if updateAssetHits.Load() != 1 {
		t.Errorf("lastAppliedVersion skip triggered extra download: hits=%d, want 1", updateAssetHits.Load())
	}

	// Calling again with CurrentVersion == "v2.5.0" must also skip cleanly.
	cfgSameVer := cfg
	cfgSameVer.CurrentVersion = "v2.5.0"
	_, skipSlot, skipApplied, err = CheckAndApplyABRelease(t.Context(), cfgSameVer, "")
	if err != nil {
		t.Fatalf("CheckAndApplyABRelease(CurrentVersion match) error: %v", err)
	}
	if skipApplied || skipSlot != 0 || updateAssetHits.Load() != 1 || len(appliedVers) != 1 {
		t.Errorf("CurrentVersion match did not skip cleanly (slot=%v, applied=%v, hits=%d, callbacks=%v)",
			skipSlot, skipApplied, updateAssetHits.Load(), appliedVers)
	}

	// Run() in AutoApply mode applies once, deduplicates subsequent ticks via lastAppliedVersion,
	// and exits cleanly when context is canceled.
	runDir := t.TempDir()
	runSlotA := filepath.Join(runDir, "slotA.img")
	runSlotB := filepath.Join(runDir, "slotB.img")
	runUboot := filepath.Join(runDir, "uboot.dat")
	if err := os.WriteFile(runSlotA, slotAOrig, 0o600); err != nil {
		t.Fatalf("WriteFile(runSlotA) error: %v", err)
	}
	if err := os.WriteFile(runSlotB, slotBOrig, 0o600); err != nil {
		t.Fatalf("WriteFile(runSlotB) error: %v", err)
	}
	if err := WriteUbootDatAtomic(runUboot, initState); err != nil {
		t.Fatalf("WriteUbootDatAtomic(runUboot) error: %v", err)
	}

	runCtx, cancelRun := context.WithCancel(t.Context())
	var runAppliedCount atomic.Int32
	appliedCh := make(chan string, 2)
	runCfg := Config{
		ReleaseURL:     srv.URL + "/releases/latest",
		ArtifactName:   "rcn_os_update.img.gz",
		CurrentVersion: "v1.0.0",
		Verifier:       verifier,
		Client:         srv.Client(),
		PollInterval:   15 * time.Millisecond,
		AutoApply:      true,
		ABFlash: ABFlashConfig{
			ActiveSlot:   SlotA,
			SlotAPath:    runSlotA,
			SlotBPath:    runSlotB,
			UbootDatPath: runUboot,
		},
		OnApplied: func(version string) {
			runAppliedCount.Add(1)
			appliedCh <- version
		},
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- Run(runCtx, runCfg)
	}()

	select {
	case ver := <-appliedCh:
		if ver != "v2.5.0" {
			cancelRun()
			t.Fatalf("Run() applied version = %q, want v2.5.0", ver)
		}
	case <-time.After(5 * time.Second):
		cancelRun()
		t.Fatal("timed out waiting for Run(AutoApply) to apply signed A/B update")
	}

	// Allow several poll intervals to pass and confirm the same version is NOT re-applied.
	time.Sleep(60 * time.Millisecond)
	cancelRun()
	if err := <-runErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() exit error = %v, want context.Canceled", err)
	}
	if runAppliedCount.Load() != 1 {
		t.Errorf("Run() applied count = %d, want 1 (must deduplicate via lastAppliedVersion)", runAppliedCount.Load())
	}
}
