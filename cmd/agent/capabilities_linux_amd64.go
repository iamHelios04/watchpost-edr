//go:build linux && amd64

package main

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// clearCapabilities uses the pure Go runtime to clear each thread's capability
// sets. New threads inherit the cleared credentials. cgo builds fail closed.
func clearCapabilities() error {
	_, _, err := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0)
	if err != 0 {
		return err
	}
	head := &unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := new([2]unix.CapUserData)
	var pinned runtime.Pinner
	pinned.Pin(head)
	pinned.Pin(data)
	defer pinned.Unpin()
	_, _, err = syscall.AllThreadsSyscall(unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(head)), uintptr(unsafe.Pointer(data)), 0)
	if err != 0 {
		return err
	}
	return nil
}
