//go:build !linux || !amd64

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "HELIOS lab agent requires Linux amd64")
	os.Exit(2)
}
