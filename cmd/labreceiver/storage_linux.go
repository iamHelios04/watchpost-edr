//go:build linux

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func storageCipher(path string) (cipher.AEAD, error) {
	if path == "" {
		return nil, nil
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Size != 32 {
		return nil, errors.New("expected an owned mode-0600 32-byte storage key")
	}
	key, err := io.ReadAll(io.LimitReader(f, 33))
	defer clear(key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("cannot read the storage key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
