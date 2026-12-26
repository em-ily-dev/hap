package hap

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
)

func TestConnSanitizeHostHeader(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	ln := &singleConnListener{conn: newConn(serverConn)}
	var gotBodies []string
	var gotHosts []string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read body: %v", err)
			}
			gotHosts = append(gotHosts, r.Host)
			gotBodies = append(gotBodies, string(b))
			w.WriteHeader(http.StatusOK)
		}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()

	body1 := "Host: keep\\032me intact\r\n"
	req1 := "POST /pair-setup HTTP/1.1\r\n" +
		"Host: Savant\\032Thermostats._hap._tcp.local\r\n" +
		"Content-Length: " + strconv.Itoa(len(body1)) + "\r\n\r\n" +
		body1
	req2 := "GET /accessories HTTP/1.1\r\n" +
		"Host: Savant Thermostats._hap._tcp.local\r\n\r\n"

	br := bufio.NewReader(clientConn)
	for i, req := range []string{req1, req2} {
		if _, err := io.WriteString(clientConn, req); err != nil {
			t.Fatalf("write req %d: %v", i, err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read resp %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("req %d status = %d, want 200", i, resp.StatusCode)
		}
	}
	clientConn.Close()
	<-done

	if len(gotHosts) != 2 {
		t.Fatalf("got %d requests, want 2", len(gotHosts))
	}
	if gotHosts[0] != "Savant%5C032Thermostats._hap._tcp.local" {
		t.Errorf("host[0] = %q", gotHosts[0])
	}
	if gotHosts[1] != "Savant%20Thermostats._hap._tcp.local" {
		t.Errorf("host[1] = %q", gotHosts[1])
	}
	if gotBodies[0] != body1 {
		t.Errorf("body[0] = %q, want %q", gotBodies[0], body1)
	}
	if gotBodies[1] != "" {
		t.Errorf("body[1] = %q, want empty", gotBodies[1])
	}
}

func TestConnSanitizeHostChunked(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	ln := &singleConnListener{conn: newConn(serverConn)}
	var gotBodies []string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			gotBodies = append(gotBodies, string(b))
			w.WriteHeader(http.StatusOK)
		}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()

	chunk := "Host: raw\\032body\r\n"
	req1 := "POST /test HTTP/1.1\r\n" +
		"Host: Savant\\032Thermostats._hap._tcp.local\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n" +
		"13\r\n" + chunk + "\r\n0\r\n\r\n"
	req2 := "GET /after HTTP/1.1\r\n" +
		"Host: Savant\\032Thermostats._hap._tcp.local\r\n\r\n"

	br := bufio.NewReader(clientConn)
	for i, req := range []string{req1, req2} {
		// Write byte-by-byte to exercise split reads across CRLF boundaries.
		for j := 0; j < len(req); j++ {
			if _, err := clientConn.Write([]byte{req[j]}); err != nil {
				t.Fatalf("write req %d byte %d: %v", i, j, err)
			}
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read resp %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("req %d status = %d, want 200", i, resp.StatusCode)
		}
	}
	clientConn.Close()
	<-done

	if len(gotBodies) != 2 || gotBodies[0] != chunk || gotBodies[1] != "" {
		t.Fatalf("gotBodies = %q", gotBodies)
	}
}

type singleConnListener struct {
	conn net.Conn
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.conn == nil {
		return nil, net.ErrClosed
	}
	c := l.conn
	l.conn = nil
	return c, nil
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return &net.TCPAddr{} }
