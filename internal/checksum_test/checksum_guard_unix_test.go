//go:build linux || darwin || freebsd

package checksum_test

import (
	"os"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"golang.org/x/sys/unix"
)

func TestChecksumGuardPages(t *testing.T) {
	page := os.Getpagesize()
	size := (65536 + page - 1) / page * page
	mapping, err := unix.Mmap(-1, 0, size+2*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(mapping)
	if err := unix.Mprotect(mapping[:page], unix.PROT_NONE); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mprotect(mapping[page+size:], unix.PROT_NONE); err != nil {
		t.Fatal(err)
	}
	data := mapping[page : page+size]
	for i := range data {
		data[i] = byte(i*37 + 11)
	}
	lengths := []int{1500, 9000, 65535, 65536}
	for n := 0; n <= 256; n++ {
		lengths = append(lengths, n)
	}
	for _, n := range lengths {
		for _, p := range [][]byte{data[:n:n], data[len(data)-n:]} {
			if got, want := checksum.Checksum(p, 0x9371), referenceChecksum(p, 0x9371); got != want {
				t.Fatalf("length=%d: got %x want %x", n, got, want)
			}
		}
	}
}
