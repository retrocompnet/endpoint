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
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Slot identifies one of the two raspi-alpine A/B rootfs partitions.
type Slot uint8

const (
	// UbootDatSize is the exact size in bytes (0x400) of raspi-alpine's
	// /uboot/uboot.dat persistence file read and written by boot.cmd.
	UbootDatSize = 1024

	// UbootDatVersion is the binary format version stored at byte offset 0x000.
	UbootDatVersion uint8 = 0x01

	// SlotA is the MBR/GPT partition index for rootfs slot A (0x02).
	SlotA Slot = 2

	// SlotB is the MBR/GPT partition index for rootfs slot B (0x03).
	SlotB Slot = 3

	// BootLimit is the U-Boot unconfirmed boot threshold (0x02) after which
	// boot.cmd automatically flips back to the opposite rootfs slot.
	BootLimit uint8 = 2

	ubootVersionOffset = 0x000
	ubootCounterOffset = 0x001
	ubootSlotOffset    = 0x002
	ubootCRCOffset     = 0x3FC
)

// Sentinel errors returned by uboot.dat codec and boot-slot helpers.
var (
	ErrInvalidUbootDat  = errors.New("updater: invalid uboot.dat")
	ErrUbootCRCMismatch = errors.New("updater: uboot.dat CRC32 mismatch")
	ErrInvalidSlot      = errors.New("updater: invalid A/B boot slot")
	ErrSlotMismatch     = errors.New("updater: uboot.dat active slot does not match running rootfs slot")
)

// Valid reports whether s is SlotA or SlotB.
func (s Slot) Valid() bool {
	return s == SlotA || s == SlotB
}

// Other returns the opposite A/B partition slot, or 0 if s is invalid.
func (s Slot) Other() Slot {
	switch s {
	case SlotA:
		return SlotB
	case SlotB:
		return SlotA
	default:
		return 0
	}
}

// String returns a human-readable slot label ("A" or "B").
func (s Slot) String() string {
	switch s {
	case SlotA:
		return "A"
	case SlotB:
		return "B"
	default:
		return fmt.Sprintf("Slot(%d)", uint8(s))
	}
}

// UbootState represents the decoded header of raspi-alpine's 1024-byte
// /uboot/uboot.dat persistence file.
type UbootState struct {
	Version     uint8
	BootCounter uint8
	ActiveSlot  Slot
}

// EncodeUbootDat encodes st into the exact 1024-byte raspi-alpine uboot.dat
// binary format with a little-endian IEEE CRC32 over bytes [0:0x3FC] stored at
// [0x3FC:0x400].
func EncodeUbootDat(st UbootState) ([]byte, error) {
	if st.Version != UbootDatVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidUbootDat, st.Version)
	}
	if !st.ActiveSlot.Valid() {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidSlot, uint8(st.ActiveSlot))
	}

	buf := make([]byte, UbootDatSize)
	buf[ubootVersionOffset] = st.Version
	buf[ubootCounterOffset] = st.BootCounter
	buf[ubootSlotOffset] = uint8(st.ActiveSlot)

	sum := crc32.ChecksumIEEE(buf[:ubootCRCOffset])
	binary.LittleEndian.PutUint32(buf[ubootCRCOffset:], sum)
	return buf, nil
}

// DecodeUbootDat validates and decodes a 1024-byte raspi-alpine uboot.dat image.
// It checks exact byte length, little-endian IEEE CRC32 over [0:0x3FC], format
// version == UbootDatVersion, and active slot membership in {SlotA, SlotB}.
func DecodeUbootDat(raw []byte) (UbootState, error) {
	if len(raw) != UbootDatSize {
		return UbootState{}, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidUbootDat, len(raw), UbootDatSize)
	}

	wantCRC := crc32.ChecksumIEEE(raw[:ubootCRCOffset])
	gotCRC := binary.LittleEndian.Uint32(raw[ubootCRCOffset:])
	if gotCRC != wantCRC {
		return UbootState{}, fmt.Errorf("%w: got 0x%08x, want 0x%08x", ErrUbootCRCMismatch, gotCRC, wantCRC)
	}

	version := raw[ubootVersionOffset]
	if version != UbootDatVersion {
		return UbootState{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidUbootDat, version)
	}

	slot := Slot(raw[ubootSlotOffset])
	if !slot.Valid() {
		return UbootState{}, fmt.Errorf("%w: got %d", ErrInvalidSlot, uint8(slot))
	}

	return UbootState{
		Version:     version,
		BootCounter: raw[ubootCounterOffset],
		ActiveSlot:  slot,
	}, nil
}

// ReadUbootDat reads and decodes the uboot.dat file at path.
func ReadUbootDat(path string) (UbootState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return UbootState{}, fmt.Errorf("read uboot.dat: %w", err)
	}
	return DecodeUbootDat(raw)
}

// WriteUbootDatAtomic encodes st and atomically replaces path using a temp file
// in the same directory, chmod 0644, file fsync, rename, and parent directory
// fsync for power-loss durability.
func WriteUbootDatAtomic(path string, st UbootState) error {
	raw, err := EncodeUbootDat(st)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, ".uboot.dat.*")
	if err != nil {
		return fmt.Errorf("create temp uboot.dat: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		// Best-effort removal of incomplete temp file on failure.
		_ = os.Remove(tmpPath)
	}

	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close() // Best-effort close before unlink.
		cleanupTmp()
		return fmt.Errorf("write temp uboot.dat: %w", err)
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		_ = tmpFile.Close() // Best-effort close before unlink.
		cleanupTmp()
		return fmt.Errorf("chmod temp uboot.dat: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close() // Best-effort close before unlink.
		cleanupTmp()
		return fmt.Errorf("fsync temp uboot.dat: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanupTmp()
		return fmt.Errorf("close temp uboot.dat: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		cleanupTmp()
		return fmt.Errorf("rename uboot.dat: %w", err)
	}

	dirFile, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open uboot.dat parent directory: %w", err)
	}
	syncErr := dirFile.Sync()
	closeErr := dirFile.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync uboot.dat parent directory: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close uboot.dat parent directory: %w", closeErr)
	}
	return nil
}

// SimulateUBootBoot simulates raspi-alpine's U-Boot boot.cmd boot-selection and
// counter-increment logic against the uboot.dat file at path.
//
// Matching boot.cmd.m4:
//   - Missing, truncated, or CRC-invalid uboot.dat triggers crcFallback=true and
//     resets state to {Version: 1, BootCounter: 0, ActiveSlot: SlotA}.
//   - An invalid partition slot resets to SlotA.
//   - If BootCounter >= BootLimit (2), U-Boot flips ActiveSlot to the opposite
//     slot and resets BootCounter to 0.
//   - Otherwise, U-Boot increments BootCounter by 1 and keeps ActiveSlot.
//   - U-Boot writes the updated 1024-byte uboot.dat back to path and boots the
//     selected slot.
func SimulateUBootBoot(path string) (selected Slot, nextState UbootState, crcFallback bool, err error) {
	raw, readErr := os.ReadFile(path)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return 0, UbootState{}, false, fmt.Errorf("read uboot.dat for boot simulation: %w", readErr)
	}

	var buf [UbootDatSize]byte
	crcValid := false
	if readErr == nil && len(raw) == UbootDatSize {
		copy(buf[:], raw)
		wantCRC := crc32.ChecksumIEEE(buf[:ubootCRCOffset])
		gotCRC := binary.LittleEndian.Uint32(buf[ubootCRCOffset:])
		crcValid = gotCRC == wantCRC
	}

	if !crcValid {
		crcFallback = true
		buf = [UbootDatSize]byte{}
		buf[ubootVersionOffset] = UbootDatVersion
		buf[ubootCounterOffset] = 0
		buf[ubootSlotOffset] = uint8(SlotA)
	}

	counter := buf[ubootCounterOffset]
	slot := Slot(buf[ubootSlotOffset])
	if !slot.Valid() {
		slot = SlotA
	}

	if counter >= BootLimit {
		slot = slot.Other()
		counter = 0
	} else {
		counter++
	}

	nextState = UbootState{
		Version:     UbootDatVersion,
		BootCounter: counter,
		ActiveSlot:  slot,
	}
	if err := WriteUbootDatAtomic(path, nextState); err != nil {
		return 0, UbootState{}, crcFallback, err
	}
	return slot, nextState, crcFallback, nil
}

// ConfirmBoot resets BootCounter to 0 in ubootDatPath for the active slot so
// U-Boot knows the running rootfs booted cleanly. If BootCounter is already 0,
// ConfirmBoot returns nil without remounting or writing uboot.dat.
func ConfirmBoot(ubootDatPath string, remountRW, remountRO func() error) error {
	st, err := ReadUbootDat(ubootDatPath)
	if err != nil {
		return err
	}
	return confirmBootState(ubootDatPath, st, remountRW, remountRO)
}

// ConfirmBootForSlot verifies that ubootDatPath's ActiveSlot matches
// runningSlot before resetting BootCounter to 0 so U-Boot knows the running
// rootfs booted cleanly. It returns ErrInvalidSlot if runningSlot is invalid,
// and refuses with ErrSlotMismatch without remounting or modifying uboot.dat if
// st.ActiveSlot != runningSlot. If ActiveSlot matches and BootCounter is
// already 0, it returns nil without remounting or writing uboot.dat.
func ConfirmBootForSlot(ubootDatPath string, runningSlot Slot, remountRW, remountRO func() error) error {
	if !runningSlot.Valid() {
		return fmt.Errorf("%w: running slot %d", ErrInvalidSlot, uint8(runningSlot))
	}
	st, err := ReadUbootDat(ubootDatPath)
	if err != nil {
		return err
	}
	if st.ActiveSlot != runningSlot {
		return fmt.Errorf("%w: uboot.dat active_slot=%s, running slot=%s", ErrSlotMismatch, st.ActiveSlot, runningSlot)
	}
	return confirmBootState(ubootDatPath, st, remountRW, remountRO)
}

func confirmBootState(ubootDatPath string, st UbootState, remountRW, remountRO func() error) error {
	if st.BootCounter == 0 {
		return nil
	}

	if remountRW != nil {
		if err := remountRW(); err != nil {
			return fmt.Errorf("remount boot rw: %w", err)
		}
	}

	st.BootCounter = 0
	writeErr := WriteUbootDatAtomic(ubootDatPath, st)

	var roErr error
	if remountRO != nil {
		roErr = remountRO()
	}

	if writeErr != nil {
		if roErr != nil {
			return fmt.Errorf("%w (remount boot ro: %v)", writeErr, roErr)
		}
		return writeErr
	}
	if roErr != nil {
		return fmt.Errorf("remount boot ro: %w", roErr)
	}
	return nil
}

// ParseActiveSlotFromCmdline extracts the active A/B rootfs Slot and block
// device prefix from a Linux kernel command line (for example,
// "root=/dev/mmcblk0p2" -> (SlotA, "/dev/mmcblk0p", nil),
// "root=/dev/sda3" -> (SlotB, "/dev/sda", nil)).
func ParseActiveSlotFromCmdline(cmdline string) (Slot, string, error) {
	var rootDev string
	for _, field := range strings.Fields(cmdline) {
		if after, ok := strings.CutPrefix(field, "root="); ok {
			rootDev = after
		}
	}
	if rootDev == "" {
		return 0, "", fmt.Errorf("%w: kernel cmdline missing root= parameter", ErrInvalidSlot)
	}
	if !strings.HasPrefix(rootDev, "/dev/") || strings.Contains(rootDev, "..") {
		return 0, "", fmt.Errorf("%w: root device %q must begin with /dev/", ErrInvalidSlot, rootDev)
	}

	splitIdx := len(rootDev)
	for splitIdx > 0 && rootDev[splitIdx-1] >= '0' && rootDev[splitIdx-1] <= '9' {
		splitIdx--
	}
	if splitIdx <= len("/dev/") || splitIdx == len(rootDev) {
		return 0, "", fmt.Errorf("%w: root device %q has no partition index", ErrInvalidSlot, rootDev)
	}

	devPrefix := rootDev[:splitIdx]
	partNum, err := strconv.Atoi(rootDev[splitIdx:])
	if err != nil {
		return 0, "", fmt.Errorf("%w: parse partition index in %q: %v", ErrInvalidSlot, rootDev, err)
	}
	slot := Slot(partNum)
	if partNum < 0 || partNum > 255 || !slot.Valid() {
		return 0, "", fmt.Errorf("%w: root device %q partition %d is not slot A (%d) or B (%d)", ErrInvalidSlot, rootDev, partNum, SlotA, SlotB)
	}
	return slot, devPrefix, nil
}
