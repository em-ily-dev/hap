package hap

import (
	"net"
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
