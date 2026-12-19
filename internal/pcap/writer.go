package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	pcapMagicLE     uint32 = 0xA1B2C3D4
	pcapVersionMaj  uint16 = 2
	pcapVersionMin  uint16 = 4
	pcapSnapLen     uint32 = 65535
	dltIEEE80211Rad uint32 = 127

	// Radiotap present bitmask: Flags (1) | Rate (2) | Channel (3) | DBM_ANTSIGNAL (5).
	rtPresentFlags uint32 = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)
	rtHeaderLen    uint16 = 15

	beaconFrameControl uint16 = 0x0080
	defaultBeaconIntTU uint16 = 100
	defaultBeaconCap   uint16 = 0x0401 // ESS + Short Slot Time
)

// ErrInvalidPath is returned when an export path is empty or contains traversal segments.
var ErrInvalidPath = errors.New("pcap: invalid export path")

// BeaconCapture describes one captured 802.11 Beacon frame for libpcap export.
type BeaconCapture struct {
	Timestamp      time.Time
	BSSID          string
	SSID           string
	FreqMHz        uint16
	RSSI           int8
	BeaconInterval uint16
	Capabilities   uint16
	RawIEs         []byte
}

// EncodeBeaconFrame builds a valid Radiotap + 802.11 Management Beacon frame.
func EncodeBeaconFrame(b BeaconCapture) []byte {
	ts := b.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	freq := b.FreqMHz
	if freq == 0 {
		freq = 2412
	}
	interval := b.BeaconInterval
	if interval == 0 {
		interval = defaultBeaconIntTU
	}
	caps := b.Capabilities
	if caps == 0 {
		caps = defaultBeaconCap
	}
	ies := b.RawIEs
	if len(ies) == 0 {
		ies = synthesizeMinimalIEs(b.SSID, freq)
	}

	bssid := parseMAC(b.BSSID)
	// 15B Radiotap + 24B 802.11 Mgmt Header + 12B Fixed Beacon Params + RawIEs.
	frame := make([]byte, int(rtHeaderLen)+24+12+len(ies))

	// Radiotap header (15 bytes, little-endian).
	frame[0] = 0 // version
	frame[1] = 0 // pad
	binary.LittleEndian.PutUint16(frame[2:4], rtHeaderLen)
	binary.LittleEndian.PutUint32(frame[4:8], rtPresentFlags)
	frame[8] = 0x00 // Flags
	frame[9] = 0x02 // Rate = 1.0 Mbps (2 * 500 kbps)
	binary.LittleEndian.PutUint16(frame[10:12], freq)
	binary.LittleEndian.PutUint16(frame[12:14], channelFlagsForFreq(freq))
	frame[14] = byte(b.RSSI)

	// 802.11 Management Beacon Header (24 bytes).
	off := int(rtHeaderLen)
	binary.LittleEndian.PutUint16(frame[off:off+2], beaconFrameControl)
	binary.LittleEndian.PutUint16(frame[off+2:off+4], 0) // Duration
	for i := range 6 {
		frame[off+4+i] = 0xFF // Addr1: broadcast DA
	}
	copy(frame[off+10:off+16], bssid[:]) // Addr2: SA
	copy(frame[off+16:off+22], bssid[:]) // Addr3: BSSID
	binary.LittleEndian.PutUint16(frame[off+22:off+24], 0)

	// Fixed Beacon Parameters (12 bytes).
	fix := off + 24
	binary.LittleEndian.PutUint64(frame[fix:fix+8], uint64(ts.UnixMicro()))
	binary.LittleEndian.PutUint16(frame[fix+8:fix+10], interval)
	binary.LittleEndian.PutUint16(frame[fix+10:fix+12], caps)

	copy(frame[fix+12:], ies)
	return frame
}

// WriteBeaconsPCAP atomically writes beacons as a Wireshark-native libpcap v2.4 file (DLT 127).
func WriteBeaconsPCAP(path string, beacons []BeaconCapture) (int, error) {
	if err := validateExportPath(path); err != nil {
		return 0, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("pcap: mkdir %s: %w", dir, err)
	}

	buf := make([]byte, 0, 24+len(beacons)*128)
	buf = appendGlobalHeader(buf)
	for _, b := range beacons {
		ts := b.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		pkt := EncodeBeaconFrame(b)
		buf = appendPacketRecord(buf, ts, pkt)
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf, 0o600); err != nil {
		return 0, fmt.Errorf("pcap: write temp %s: %w", tmp, err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("pcap: chmod temp %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("pcap: rename %s: %w", path, err)
	}
	return len(beacons), nil
}

func validateExportPath(path string) error {
	p := strings.TrimSpace(path)
	if p == "" || strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	for seg := range strings.SplitSeq(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal rejected: %q", ErrInvalidPath, path)
		}
	}
	return nil
}

func appendGlobalHeader(dst []byte) []byte {
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagicLE)
	binary.LittleEndian.PutUint16(hdr[4:6], pcapVersionMaj)
	binary.LittleEndian.PutUint16(hdr[6:8], pcapVersionMin)
	binary.LittleEndian.PutUint32(hdr[8:12], 0)  // thiszone
	binary.LittleEndian.PutUint32(hdr[12:16], 0) // sigfigs
	binary.LittleEndian.PutUint32(hdr[16:20], pcapSnapLen)
	binary.LittleEndian.PutUint32(hdr[20:24], dltIEEE80211Rad)
	return append(dst, hdr[:]...)
}

func appendPacketRecord(dst []byte, ts time.Time, pkt []byte) []byte {
	var rec [16]byte
	sec := ts.Unix()
	usec := ts.Nanosecond() / 1000
	binary.LittleEndian.PutUint32(rec[0:4], uint32(sec))
	binary.LittleEndian.PutUint32(rec[4:8], uint32(usec))
	n := uint32(len(pkt))
	binary.LittleEndian.PutUint32(rec[8:12], n)
	binary.LittleEndian.PutUint32(rec[12:16], n)
	dst = append(dst, rec[:]...)
	return append(dst, pkt...)
}

func channelFlagsForFreq(freq uint16) uint16 {
	if freq >= 5000 {
		return 0x0140 // 5 GHz spectrum | OFDM
	}
	return 0x00A0 // 2 GHz spectrum | CCK
}

func synthesizeMinimalIEs(ssid string, freq uint16) []byte {
	if len(ssid) > 32 {
		ssid = ssid[:32]
	}
	out := make([]byte, 0, 2+len(ssid)+3)
	out = append(out, 0x00, byte(len(ssid)))
	out = append(out, ssid...)
	if ch := freqToChan(freq); ch > 0 {
		out = append(out, 0x03, 0x01, ch)
	}
	return out
}

func freqToChan(freq uint16) byte {
	switch {
	case freq >= 2412 && freq <= 2472:
		return byte((freq-2407)/5)
	case freq == 2484:
		return 14
	case freq >= 5180 && freq <= 5885:
		return byte((freq-5000)/5)
	default:
		return 1
	}
}

func parseMAC(s string) [6]byte {
	var out [6]byte
	norm := strings.ReplaceAll(strings.TrimSpace(s), "-", ":")
	parts := strings.Split(norm, ":")
	if len(parts) != 6 {
		return out
	}
	for i := range 6 {
		v, err := strconv.ParseUint(parts[i], 16, 8)
		if err == nil {
			out[i] = byte(v)
		}
	}
	return out
}
