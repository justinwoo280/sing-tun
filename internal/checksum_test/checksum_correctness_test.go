package checksum_test

import (
	"fmt"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/internal/tschecksum"
)

func referenceChecksum(p []byte, initial uint16) uint16 {
	sum := uint64(initial)
	for len(p) >= 2 {
		sum += uint64(p[0])<<8 | uint64(p[1])
		p = p[2:]
	}
	if len(p) != 0 {
		sum += uint64(p[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&65535 + sum>>16
	}
	return uint16(sum)
}

func TestChecksumBoundaries(t *testing.T) {
	data := make([]byte, (2<<20)+128)
	for pattern := 0; pattern < 3; pattern++ {
		var state uint32 = 0x12345678
		for i := range data {
			state ^= state << 13
			state ^= state >> 17
			state ^= state << 5
			switch pattern {
			case 0:
				data[i] = byte(state)
			case 1:
				data[i] = 255
			case 2:
				data[i] = 0
			}
		}
		lengths := []int{1200, 1500, 9000, 32767, 32768, 65534, 65535, 65536, (1 << 20) - 1, 1 << 20, (1 << 20) + 1, (2 << 20) + 1}
		for n := 0; n <= 256; n++ {
			lengths = append(lengths, n)
		}
		for _, n := range lengths {
			for offset := 0; offset < 32; offset++ {
				p := data[offset : offset+n : offset+n]
				for _, initial := range []uint16{0, 1, 0x5a93, 65535} {
					want := referenceChecksum(p, initial)
					if got := checksum.Checksum(p, initial); got != want {
						t.Fatalf("pattern=%d length=%d offset=%d initial=%x: got %x want %x", pattern, n, offset, initial, got, want)
					}
					if got := tschecksum.Checksum(p, initial); got != want {
						t.Fatalf("tschecksum: got %x want %x", got, want)
					}
				}
			}
		}
	}
}

func BenchmarkPacketChecksum(b *testing.B) {
	for _, n := range []int{40, 1500, 65535} {
		data := make([]byte, n+1)
		for i := range data {
			data[i] = byte(i*31 + 7)
		}
		for _, offset := range []int{0, 1} {
			p := data[offset : offset+n]
			b.Run(fmt.Sprintf("n=%d/offset=%d/selected", n, offset), func(b *testing.B) {
				b.SetBytes(int64(n))
				for b.Loop() {
					checksum.Checksum(p, 0x5a93)
				}
			})
			b.Run(fmt.Sprintf("n=%d/offset=%d/generic", n, offset), func(b *testing.B) {
				b.SetBytes(int64(n))
				for b.Loop() {
					checksum.ChecksumDefault(p, 0x5a93)
				}
			})
		}
	}
}
