//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/spool"
	"helios.local/edr/schema/events"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		class := "failed"
		switch {
		case errors.Is(err, spool.ErrFull):
			class = "full"
		case errors.Is(err, spool.ErrExpired):
			class = "expired"
		case errors.Is(err, unix.ENOSPC):
			class = "disk_full"
		case errors.Is(err, unix.EWOULDBLOCK):
			class = "busy"
		}
		fmt.Fprintf(os.Stderr, "{\"state\":%q}\n", class)
		os.Exit(1)
	}
}

func run(args []string) (err error) {
	flags := flag.NewFlagSet("labspool", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("directory", "", "existing private spool directory")
	keyFD := flags.Int("key-fd", -1, "inherited pipe carrying 32 key bytes")
	maxBytes := flags.Int64("max-bytes", 1<<20, "ciphertext byte budget")
	maxRecords := flags.Int("max-records", 256, "record count budget")
	maxAge := flags.Duration("max-age", time.Hour, "maximum age for replay")
	if err := flags.Parse(args); err != nil || *dir == "" || flags.NArg() < 1 || flags.NArg() > 2 || *keyFD < 3 {
		return errors.New("invalid spool arguments")
	}
	command := flags.Arg(0)
	if command == "ack" {
		if flags.NArg() != 2 || !events.ValidUUID(flags.Arg(1)) {
			return errors.New("invalid acknowledgment")
		}
	} else if (command != "put" && command != "replay" && command != "expire") || flags.NArg() != 1 {
		return errors.New("invalid spool command")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(*keyFD, &stat); err != nil {
		return err
	}
	mode, err := unix.FcntlInt(uintptr(*keyFD), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFIFO || mode&unix.O_ACCMODE != unix.O_RDONLY {
		return errors.New("spool key must arrive on a dedicated read-only pipe")
	}
	unix.CloseOnExec(*keyFD)
	f := os.NewFile(uintptr(*keyFD), "key-pipe")
	var key [32]byte
	_, readErr := io.ReadFull(f, key[:])
	if err := errors.Join(readErr, f.Close()); err != nil {
		clear(key[:])
		return err
	}
	s, err := spool.Open(*dir, key[:], spool.Limits{Records: *maxRecords, Bytes: *maxBytes, Age: *maxAge})
	clear(key[:])
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	count := 0
	switch command {
	case "put":
		reader := bufio.NewReaderSize(os.Stdin, events.MaxLine+1)
		for {
			line, e := reader.ReadSlice('\n')
			if e == io.EOF && len(line) == 0 {
				break
			}
			if e != nil {
				return e
			}
			if e = s.Append(line, time.Now()); e != nil {
				return e
			}
			count++
		}
	case "replay":
		err = s.Replay(time.Now(), func(line []byte) error {
			if _, err := os.Stdout.Write(line); err != nil {
				return err
			}
			count++
			return nil
		})
	case "ack":
		err = s.Ack(flags.Arg(1))
	case "expire":
		count, err = s.Expire(time.Now())
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stderr).Encode(struct {
		State     string `json:"state"`
		Records   int    `json:"records"`
		Recovered int    `json:"recovered_partial_writes"`
	}{"complete", count, s.Recovered})
}
