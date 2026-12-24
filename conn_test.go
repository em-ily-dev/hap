package hap

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
)

func TestConnCloseUnregisters(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()

	c := newConn(server)
	addr := server.RemoteAddr().String()
	setConn(addr, c)

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if conns()[addr] != nil {
		t.Fatal("closed connection retained")
	}

	server1, client1 := net.Pipe()
	defer client1.Close()
	server2, client2 := net.Pipe()
	defer client2.Close()

	c1 := newConn(server1)
	c2 := newConn(server2)
	defer c2.Close()

	setConn(addr, c1)
	setConn(addr, c2)
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}
	if conns()[addr] != c2 {
		t.Fatal("replacement connection was unexpectedly removed")
	}
}

func TestConnConcurrentEncryptedWrites(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()

	c := newConn(server)
	defer c.Close()

	var shared [32]byte
	shared[0] = 1
	s, err := newSession(shared, Pairing{})
	if err != nil {
		t.Fatal(err)
	}
	c.ss = s
	readerSession := &session{decryptKey: s.encryptKey}

	const writers = 30
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := fmt.Fprintf(c, "message-%02d\n", i)
			errs <- err
		}(i)
	}

	seen := map[string]bool{}
	reader := bufio.NewReader(client)
	for i := 0; i < writers; i++ {
		r, err := readerSession.Decrypt(reader)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(b, []byte("message-")) || seen[string(b)] {
			t.Fatal(string(b))
		}
		seen[string(b)] = true
	}

	wg.Wait()
	for i := 0; i < writers; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

type errWriteConn struct {
	net.Conn
	writeN   int
	writeErr error
}

func (c *errWriteConn) Write(b []byte) (int, error) {
	return c.writeN, c.writeErr
}

func TestConnEncryptedWriteErrorCloses(t *testing.T) {
	tests := []struct {
		name    string
		writeN  int
		err     error
		wantErr error
	}{
		{name: "write error", writeN: 0, err: io.ErrClosedPipe, wantErr: io.ErrClosedPipe},
		{name: "short write", writeN: 1, err: nil, wantErr: io.ErrShortWrite},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()

			c := newConn(&errWriteConn{Conn: server, writeN: tc.writeN, writeErr: tc.err})
			defer c.Close()

			var shared [32]byte
			shared[0] = 2
			s, err := newSession(shared, Pairing{})
			if err != nil {
				t.Fatal(err)
			}
			c.ss = s

			addr := server.RemoteAddr().String()
			setConn(addr, c)

			if _, err := c.Write([]byte("hello")); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
			if conns()[addr] != nil {
				t.Fatal("failed encrypted write left connection registered")
			}
		})
	}
}
