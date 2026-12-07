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
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"retrocomp.network/pkg/keytable"
)

const (
	// DefaultMaxRootfsBytes caps decompressed A/B rootfs images (512 MiB) when
	// ABFlashConfig.MaxImageBytes is not explicitly set.
	DefaultMaxRootfsBytes int64 = 512 << 20

	abCopyBufSize = 32 << 10

	posixFadvDontNeed = 4      // POSIX_FADV_DONTNEED on Linux
	blkFlshBuf        = 0x1261 // BLKFLSBUF ioctl on Linux block devices
)

// abFlashMu serializes full A/B slot flash operations (from initial uboot.dat
// check through slot write, read-back verification, and uboot.dat switch) so
// concurrent calls cannot interleave slot writes. Lock order: abFlashMu before
// ubootMu.
var abFlashMu sync.Mutex

// ubootMu serializes /uboot remounts and uboot.dat reads/writes across A/B
// updates and boot confirmation so concurrent calls cannot leave /uboot
// remounted read-only mid-write.
var ubootMu sync.Mutex

// Sentinel errors returned by ApplySignedABUpdate.
var (
	ErrInvalidABConfig  = errors.New("updater: invalid A/B flash configuration")
	ErrImageTooLarge    = errors.New("updater: decompressed rootfs image exceeds size limit")
	ErrReadBackMismatch = errors.New("updater: flashed slot read-back SHA-384 digest mismatch")
	ErrUnconfirmedBoot  = errors.New("updater: refusing A/B update on unconfirmed boot or mismatched active slot")
)

// ConfirmBootSerialized invokes ConfirmBoot while holding ubootMu so /uboot
// remount+write operations cannot race with ApplySignedABUpdate.
func ConfirmBootSerialized(ubootDatPath string, remountRW, remountRO func() error) error {
	ubootMu.Lock()
	defer ubootMu.Unlock()
	return ConfirmBoot(ubootDatPath, remountRW, remountRO)
}

// ConfirmBootSerializedForSlot parses the currently running A/B rootfs slot
// from cmdlinePath (default "/proc/cmdline") and invokes ConfirmBootForSlot
// while holding ubootMu so /uboot remount+write operations cannot race with
// ApplySignedABUpdate and a mismatched active slot is rejected with
// ErrSlotMismatch.
func ConfirmBootSerializedForSlot(cmdlinePath, ubootDatPath string, remountRW, remountRO func() error) error {
	if cmdlinePath == "" {
		cmdlinePath = "/proc/cmdline"
	}
	raw, err := os.ReadFile(cmdlinePath)
	if err != nil {
		return fmt.Errorf("read kernel cmdline %q: %w", cmdlinePath, err)
	}
	runningSlot, _, err := ParseActiveSlotFromCmdline(string(raw))
	if err != nil {
		return err
	}
	ubootMu.Lock()
	defer ubootMu.Unlock()
	return ConfirmBootForSlot(ubootDatPath, runningSlot, remountRW, remountRO)
}

// ABFlashConfig configures a verified A/B rootfs partition flash and uboot.dat
// slot switch.
type ABFlashConfig struct {
	Verifier      *keytable.Verifier
	ActiveSlot    Slot
	SlotAPath     string
	SlotBPath     string
	UbootDatPath  string
	RemountBootRW func() error
	RemountBootRO func() error
	MaxImageBytes int64
}

func validateABFlashConfig(cfg ABFlashConfig) error {
	if cfg.Verifier == nil {
		return ErrNilVerifier
	}
	if !cfg.ActiveSlot.Valid() {
		return fmt.Errorf("%w: active slot %d", ErrInvalidSlot, uint8(cfg.ActiveSlot))
	}
	if cfg.SlotAPath == "" || cfg.SlotBPath == "" || cfg.UbootDatPath == "" {
		return fmt.Errorf("%w: slot paths and uboot.dat path are required", ErrInvalidABConfig)
	}
	cleanA := filepath.Clean(cfg.SlotAPath)
	cleanB := filepath.Clean(cfg.SlotBPath)
	if cleanA == cleanB {
		return fmt.Errorf("%w: slot A and slot B paths must be distinct", ErrInvalidABConfig)
	}
	if statA, errA := os.Stat(cleanA); errA == nil {
		if statB, errB := os.Stat(cleanB); errB == nil && os.SameFile(statA, statB) {
			return fmt.Errorf("%w: slot A and slot B paths resolve to the same file", ErrInvalidABConfig)
		}
	}
	return nil
}

// ResolveLiveABFlashConfig reads kernel command-line parameters from
// cmdlinePath (default "/proc/cmdline") to determine the running A/B rootfs
// slot and derives both slot block-device paths alongside ubootDatPath
// (default "/uboot/uboot.dat").
func ResolveLiveABFlashConfig(
	cmdlinePath, ubootDatPath string,
	verifier *keytable.Verifier,
	remountRW, remountRO func() error,
) (ABFlashConfig, error) {
	if cmdlinePath == "" {
		cmdlinePath = "/proc/cmdline"
	}
	if ubootDatPath == "" {
		ubootDatPath = "/uboot/uboot.dat"
	}
	raw, err := os.ReadFile(cmdlinePath)
	if err != nil {
		return ABFlashConfig{}, fmt.Errorf("read kernel cmdline %q: %w", cmdlinePath, err)
	}
	activeSlot, devPrefix, err := ParseActiveSlotFromCmdline(string(raw))
	if err != nil {
		return ABFlashConfig{}, err
	}
	cfg := ABFlashConfig{
		Verifier:      verifier,
		ActiveSlot:    activeSlot,
		SlotAPath:     fmt.Sprintf("%s%d", devPrefix, SlotA),
		SlotBPath:     fmt.Sprintf("%s%d", devPrefix, SlotB),
		UbootDatPath:  ubootDatPath,
		RemountBootRW: remountRW,
		RemountBootRO: remountRO,
	}
	if err := validateABFlashConfig(cfg); err != nil {
		return ABFlashConfig{}, err
	}
	return cfg, nil
}

// ApplySignedABUpdate verifies a CRYPTO_SUITE_VERSION_V1 signed ReleaseManifest
// over gzippedRootfs, streams the decompressed ext4 rootfs strictly to the
// inactive A/B slot, verifies full read-back SHA-384 integrity from the target
// slot, and only then atomically switches uboot.dat to boot the new slot with
// BootCounter = 0.
//
// On any verification, decompression, I/O, or read-back failure, neither the
// active slot nor uboot.dat is modified.
func ApplySignedABUpdate(ctx context.Context, cfg ABFlashConfig, manifest *ReleaseManifest, gzippedRootfs []byte) (Slot, error) {
	return applySignedABUpdateFromReader(ctx, cfg, manifest, bytes.NewReader(gzippedRootfs))
}

// ApplySignedABUpdateFromFile behaves like ApplySignedABUpdate while streaming
// the verified gzipped rootfs artifact directly from artifactPath without
// buffering the full compressed image in memory.
func ApplySignedABUpdateFromFile(ctx context.Context, cfg ABFlashConfig, manifest *ReleaseManifest, artifactPath string) (Slot, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := validateABFlashConfig(cfg); err != nil {
		return 0, err
	}
	if artifactPath == "" {
		return 0, fmt.Errorf("%w: artifact path is required", ErrInvalidManifest)
	}
	f, err := os.OpenFile(artifactPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, fmt.Errorf("open verified artifact %q: %w", artifactPath, err)
	}
	defer func() {
		// Read-only handle; close error cannot affect flashed slot integrity.
		_ = f.Close()
	}()
	st, err := f.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat verified artifact %q: %w", artifactPath, err)
	}
	if !st.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: artifact %q must be a regular file", ErrInvalidManifest, artifactPath)
	}
	return applySignedABUpdateFromReader(ctx, cfg, manifest, f)
}

func applySignedABUpdateFromReader(ctx context.Context, cfg ABFlashConfig, manifest *ReleaseManifest, src io.ReadSeeker) (Slot, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := validateABFlashConfig(cfg); err != nil {
		return 0, err
	}

	// Serialize the full verification + flash sequence (signature/digest check
	// -> initial uboot.dat check -> single-pass compressed-hash + slot write
	// -> single-FD read-back -> uboot.dat flip) so concurrent calls cannot
	// interleave writes to the inactive slot.
	abFlashMu.Lock()
	defer abFlashMu.Unlock()

	// Step 1: Fail-closed CRYPTO_SUITE_VERSION_V1 signature + pre-flash SHA-384
	// verification BEFORE touching any block device or uboot.dat.
	wantDigest, err := verifyManifestSignature(cfg.Verifier, manifest)
	if err != nil {
		return 0, err
	}
	if err := verifyArtifactReaderDigest(manifest, wantDigest, src); err != nil {
		return 0, err
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("rewind verified artifact stream: %w", err)
	}

	// Step 1.5: Refuse to flash the inactive slot unless uboot.dat confirms the
	// currently running slot booted cleanly (BootCounter == 0 && ActiveSlot == cfg.ActiveSlot).
	ubootMu.Lock()
	preState, err := ReadUbootDat(cfg.UbootDatPath)
	ubootMu.Unlock()
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrUnconfirmedBoot, err)
	}
	if preState.BootCounter != 0 || preState.ActiveSlot != cfg.ActiveSlot {
		return 0, fmt.Errorf("%w: uboot.dat has active_slot=%s boot_counter=%d, running slot=%s",
			ErrUnconfirmedBoot, preState.ActiveSlot, preState.BootCounter, cfg.ActiveSlot)
	}

	// Step 2: Always target the inactive slot; never write to ActiveSlot.
	targetSlot := cfg.ActiveSlot.Other()
	targetPath := filepath.Clean(cfg.SlotBPath)
	if targetSlot == SlotA {
		targetPath = filepath.Clean(cfg.SlotAPath)
	}

	maxImageBytes := cfg.MaxImageBytes
	if maxImageBytes <= 0 {
		maxImageBytes = DefaultMaxRootfsBytes
	}

	// Steps 3 & 4: Verify exact compressed bytes against manifest.SizeBytes and
	// manifest.SHA384Hex in the same pass as decompression with a strict size cap,
	// stream to target, fsync, evict page cache, seek back to 0, and verify
	// read-back SHA-384 directly on the already-opened target FD.
	if err := flashAndVerifySlot(ctx, targetPath, src, maxImageBytes, manifest.SizeBytes, wantDigest); err != nil {
		return 0, err
	}

	// Step 5: Atomically flip uboot.dat to targetSlot with BootCounter = 0.
	ubootMu.Lock()
	defer ubootMu.Unlock()

	curState, err := ReadUbootDat(cfg.UbootDatPath)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrUnconfirmedBoot, err)
	}
	if curState.BootCounter != 0 || curState.ActiveSlot != cfg.ActiveSlot {
		return 0, fmt.Errorf("%w: uboot.dat changed before flip (active_slot=%s boot_counter=%d, running slot=%s)",
			ErrUnconfirmedBoot, curState.ActiveSlot, curState.BootCounter, cfg.ActiveSlot)
	}

	if cfg.RemountBootRW != nil {
		if err := cfg.RemountBootRW(); err != nil {
			return 0, fmt.Errorf("remount boot rw: %w", err)
		}
	}

	writeErr := WriteUbootDatAtomic(cfg.UbootDatPath, UbootState{
		Version:     UbootDatVersion,
		BootCounter: 0,
		ActiveSlot:  targetSlot,
	})

	var roErr error
	if cfg.RemountBootRO != nil {
		roErr = cfg.RemountBootRO()
	}

	if writeErr != nil {
		if roErr != nil {
			return 0, fmt.Errorf("%w (remount boot ro: %v)", writeErr, roErr)
		}
		return 0, writeErr
	}
	if roErr != nil {
		return 0, fmt.Errorf("remount boot ro: %w", roErr)
	}
	return targetSlot, nil
}

type byteCountWriter struct {
	n int64
}

func (c *byteCountWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

func flashAndVerifySlot(
	ctx context.Context,
	targetPath string,
	src io.Reader,
	maxImageBytes int64,
	wantCompressedSize int64,
	wantCompressedDigest []byte,
) error {
	if src == nil {
		return fmt.Errorf("%w: artifact reader is nil", ErrInvalidManifest)
	}
	if wantCompressedSize < 0 || wantCompressedSize > MaxArtifactBytes || len(wantCompressedDigest) != sha512.Size384 {
		return fmt.Errorf("%w: invalid compressed artifact digest parameters", ErrInvalidManifest)
	}

	compressedHasher := sha512.New384()
	var compressedCounter byteCountWriter
	compressedTee := io.TeeReader(
		io.LimitReader(src, wantCompressedSize+1),
		io.MultiWriter(compressedHasher, &compressedCounter),
	)

	gz, err := gzip.NewReader(compressedTee)
	if err != nil {
		return fmt.Errorf("open gzip rootfs: %w", err)
	}
	gzClosed := false
	defer func() {
		if !gzClosed {
			// Best-effort close on error path; happy path checks gz.Close() explicitly.
			_ = gz.Close()
		}
	}()

	targetPath = filepath.Clean(targetPath)
	isDevPath := strings.HasPrefix(targetPath, "/dev/")
	openFlags := os.O_RDWR | syscall.O_NOFOLLOW
	if !isDevPath {
		openFlags |= os.O_CREATE
	}
	targetFile, err := os.OpenFile(targetPath, openFlags, 0o600)
	if err != nil {
		return fmt.Errorf("open target slot: %w", err)
	}
	targetClosed := false
	defer func() {
		if !targetClosed {
			// Best-effort close on error path; happy path checks targetFile.Close() explicitly.
			_ = targetFile.Close()
		}
	}()

	stat, err := targetFile.Stat()
	if err != nil {
		return fmt.Errorf("stat target slot: %w", err)
	}
	if isDevPath {
		if stat.Mode()&os.ModeDevice == 0 || stat.Mode()&os.ModeCharDevice != 0 {
			return fmt.Errorf("%w: target path %q is not a block device", ErrInvalidABConfig, targetPath)
		}
	} else if !stat.Mode().IsRegular() {
		return fmt.Errorf("%w: target path %q must be a regular file", ErrInvalidABConfig, targetPath)
	}

	limited := io.LimitReader(gz, maxImageBytes+1)
	hasher := sha512.New384()
	buf := make([]byte, abCopyBufSize)
	var written int64

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := limited.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > maxImageBytes {
				return fmt.Errorf("%w: exceeded %d bytes", ErrImageTooLarge, maxImageBytes)
			}
			chunk := buf[:n]
			if _, writeErr := targetFile.Write(chunk); writeErr != nil {
				return fmt.Errorf("write target slot: %w", writeErr)
			}
			// hash.Hash.Write never returns an error.
			_, _ = hasher.Write(chunk)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			if compressedCounter.n > wantCompressedSize {
				return fmt.Errorf("%w: %w: compressed stream exceeded manifest size %d bytes", ErrArtifactTooLarge, ErrSizeMismatch, wantCompressedSize)
			}
			return fmt.Errorf("decompress gzip rootfs: %w", readErr)
		}
	}

	gzClosed = true
	if err := gz.Close(); err != nil {
		return fmt.Errorf("verify gzip trailer: %w", err)
	}
	// Drain any remaining bytes up to wantCompressedSize+1 so the compressed
	// byte count and SHA-384 digest cover the full input stream.
	if _, err := io.Copy(io.Discard, compressedTee); err != nil {
		return fmt.Errorf("drain compressed rootfs stream: %w", err)
	}
	if compressedCounter.n > wantCompressedSize {
		return fmt.Errorf("%w: %w: compressed stream exceeded manifest size %d bytes", ErrArtifactTooLarge, ErrSizeMismatch, wantCompressedSize)
	}
	if compressedCounter.n != wantCompressedSize {
		return fmt.Errorf("%w: got %d compressed bytes, manifest expects %d", ErrSizeMismatch, compressedCounter.n, wantCompressedSize)
	}
	if subtle.ConstantTimeCompare(compressedHasher.Sum(nil), wantCompressedDigest) != 1 {
		return ErrHashMismatch
	}
	if written == 0 {
		return fmt.Errorf("%w: decompressed rootfs image is empty", ErrInvalidManifest)
	}

	if stat.Mode().IsRegular() {
		if err := targetFile.Truncate(written); err != nil {
			return fmt.Errorf("truncate target slot image: %w", err)
		}
	}

	if err := targetFile.Sync(); err != nil {
		return fmt.Errorf("fsync target slot: %w", err)
	}

	// Single-FD read-back: drop page cache on the already-opened target FD,
	// seek back to offset 0, and verify SHA-384 without reopening by path.
	dropPageCache(targetFile, written)
	if _, err := targetFile.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek target slot for read-back: %w", err)
	}
	if err := verifySlotReadBackFD(ctx, targetFile, written, hasher.Sum(nil)); err != nil {
		return err
	}

	targetClosed = true
	if err := targetFile.Close(); err != nil {
		return fmt.Errorf("close target slot: %w", err)
	}
	return nil
}

func dropPageCache(f *os.File, length int64) {
	if f == nil {
		return
	}
	isBlockDev := false
	if st, err := f.Stat(); err == nil && st.Mode()&os.ModeDevice != 0 && st.Mode()&os.ModeCharDevice == 0 {
		isBlockDev = true
	}
	rawConn, err := f.SyscallConn()
	if err != nil {
		return
	}
	// Best-effort Linux page cache eviction before hashing so read-back
	// verifies storage media rather than dirty/clean RAM pages.
	_ = rawConn.Control(func(fd uintptr) {
		_, _, _ = syscall.Syscall6(syscall.SYS_FADVISE64, fd, 0, uintptr(length), posixFadvDontNeed, 0, 0)
		if isBlockDev {
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, blkFlshBuf, 0)
		}
	})
}

func verifySlotReadBackFD(ctx context.Context, f *os.File, written int64, wantDigest []byte) error {
	hasher := sha512.New384()
	buf := make([]byte, abCopyBufSize)
	remaining := written
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		toRead := int64(len(buf))
		if remaining < toRead {
			toRead = remaining
		}
		n, readErr := io.ReadFull(f, buf[:toRead])
		if readErr != nil {
			return fmt.Errorf("%w: read-back failed after %d/%d bytes: %v", ErrReadBackMismatch, written-remaining+int64(n), written, readErr)
		}
		// hash.Hash.Write never returns an error.
		_, _ = hasher.Write(buf[:n])
		remaining -= int64(n)
	}

	gotDigest := hasher.Sum(nil)
	if subtle.ConstantTimeCompare(gotDigest, wantDigest) != 1 {
		return ErrReadBackMismatch
	}
	return nil
}
