package hap

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/ioutil"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/brutella/hap/log"
)

type conn struct {
	net.Conn

	// s and ss are used to encrypt data. s is used to temporarily store the session.
	// After the next read, ss becomes s and the session is encrypted from then on.
	// ------------------------------------------------------------------------------------
	// 2022-02-17 (mah) This workaround is needed because switching to encryption is done
	// after sending a response. But Write() on http.ResponseWriter is not immediate.
	// So therefore we wait until the next read.
	s       *session
	smu     sync.Mutex
	writeMu sync.Mutex
	ss      *session

	readBuf io.Reader

	// HTTP/1.1 Host header sanitization state (see sanitizeHostLine).
	pending       []byte
	inBuf         []byte
	bodyLeft      int64
	contentLength int64
	chunked       bool
	sawChunked    bool
	chunkLeft     int64
	inTrailers    bool
	inHeader      bool
}

func newConn(c net.Conn) *conn {
	return &conn{
		Conn: c,
		smu:  sync.Mutex{},
	}
}

func (c *conn) Upgrade(s *session) {
	c.smu.Lock()
	c.s = s
	c.smu.Unlock()
}

// Write writes bytes to the connection.
// The written bytes are encrypted when possible.
func (c *conn) Write(b []byte) (int, error) {
	// Keep the encryption nonce order identical to the socket write order.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.smu.Lock()
	ss := c.ss
	c.smu.Unlock()
	if err := c.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return 0, err
	}
	defer c.Conn.SetWriteDeadline(time.Time{})
	if ss == nil {
		return c.Conn.Write(b)
	}

	var buf bytes.Buffer
	buf.Write(b)
	enc, err := ss.Encrypt(&buf)

	if err != nil {
		log.Debug.Println("encryption failed:", err)
		err = c.Conn.Close()
		return 0, err
	}

	encB, err := ioutil.ReadAll(enc)
	if err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(encB)
	if err != nil || n != len(encB) {
		c.Close()
		if err == nil {
			err = io.ErrShortWrite
		}
		return 0, err
	}

	return len(b), nil
}

const (
	packetSize    = 0x400
	maxHeaderLine = 64 << 10
)

// Read reads bytes from the connection, decrypting when upgraded and
// percent-encoding invalid characters in incoming HTTP Host headers
// (such as DNS-SD \032 escapes sent by iOS for service names with spaces).
func (c *conn) Read(b []byte) (int, error) {
	for {
		if len(c.pending) > 0 {
			n := copy(b, c.pending)
			c.pending = c.pending[n:]
			if len(c.pending) == 0 {
				c.pending = nil
			}
			return n, nil
		}

		if c.bodyLeft > 0 {
			return c.readBody(b, &c.bodyLeft)
		}
		if c.chunked && c.chunkLeft > 0 {
			return c.readBody(b, &c.chunkLeft)
		}

		if err := c.processLine(); err != nil {
			if len(c.pending) > 0 {
				n := copy(b, c.pending)
				c.pending = c.pending[n:]
				if len(c.pending) == 0 {
					c.pending = nil
				}
				return n, nil
			}
			return 0, err
		}
	}
}

// readBody passes up to *rem bytes of an HTTP body directly through
// without inspecting or rewriting them.
func (c *conn) readBody(b []byte, rem *int64) (int, error) {
	limit := len(b)
	if int64(limit) > *rem {
		limit = int(*rem)
	}
	if len(c.inBuf) > 0 {
		n := copy(b[:limit], c.inBuf)
		c.inBuf = c.inBuf[n:]
		if len(c.inBuf) == 0 {
			c.inBuf = nil
		}
		*rem -= int64(n)
		return n, nil
	}
	n, err := c.readRaw(b[:limit])
	*rem -= int64(n)
	return n, err
}

// processLine reads until a complete CRLF-terminated line is available
// in c.inBuf, then appends it (sanitizing Host headers) to c.pending.
func (c *conn) processLine() error {
	for {
		if idx := bytes.Index(c.inBuf, []byte("\r\n")); idx >= 0 {
			line := c.inBuf[:idx]
			c.inBuf = c.inBuf[idx+2:]
			if len(c.inBuf) == 0 {
				c.inBuf = nil
			}
			c.handleLine(line)
			return nil
		}
		if len(c.inBuf) >= maxHeaderLine {
			c.pending = append(c.pending, c.inBuf...)
			c.inBuf = nil
			return nil
		}
		var tmp [packetSize]byte
		n, err := c.readRaw(tmp[:])
		if n > 0 {
			c.inBuf = append(c.inBuf, tmp[:n]...)
		}
		if err != nil {
			if len(c.inBuf) > 0 {
				c.pending = append(c.pending, c.inBuf...)
				c.inBuf = nil
			}
			return err
		}
	}
}

func (c *conn) handleLine(line []byte) {
	if c.chunked {
		c.pending = append(c.pending, line...)
		c.pending = append(c.pending, '\r', '\n')
		if c.inTrailers {
			if len(line) == 0 {
				c.chunked = false
				c.inTrailers = false
			}
			return
		}
		sizePart, _, _ := bytes.Cut(line, []byte(";"))
		sz, err := strconv.ParseInt(string(bytes.TrimSpace(sizePart)), 16, 64)
		if err != nil || sz <= 0 {
			c.inTrailers = true
		} else {
			c.chunkLeft = sz + 2 // chunk data + trailing CRLF
		}
		return
	}

	if !c.inHeader {
		// Request line (or leading empty line per RFC 7230 3.5).
		c.pending = append(c.pending, line...)
		c.pending = append(c.pending, '\r', '\n')
		if len(line) > 0 {
			c.inHeader = true
		}
		return
	}

	if len(line) == 0 {
		// End of headers.
		c.pending = append(c.pending, '\r', '\n')
		c.inHeader = false
		if c.sawChunked {
			c.chunked = true
		} else {
			c.bodyLeft = c.contentLength
		}
		c.contentLength = 0
		c.sawChunked = false
		return
	}

	if len(line) >= 15 && bytes.EqualFold(line[:15], []byte("Content-Length:")) {
		if n, err := strconv.ParseInt(string(bytes.TrimSpace(line[15:])), 10, 64); err == nil && n >= 0 {
			c.contentLength = n
		}
	} else if len(line) >= 18 && bytes.EqualFold(line[:18], []byte("Transfer-Encoding:")) {
		if bytes.Contains(bytes.ToLower(line[18:]), []byte("chunked")) {
			c.sawChunked = true
		}
	} else if len(line) >= 5 && bytes.EqualFold(line[:5], []byte("Host:")) {
		line = sanitizeHostLine(line)
	}
	c.pending = append(c.pending, line...)
	c.pending = append(c.pending, '\r', '\n')
}

// sanitizeHostLine percent-encodes bytes in a Host header value that
// net/http rejects (such as DNS-SD \032 escapes or raw spaces).
func sanitizeHostLine(line []byte) []byte {
	val := bytes.Trim(line[5:], " \t")
	clean := true
	for _, b := range val {
		if !isValidHostByte(b) {
			clean = false
			break
		}
	}
	if clean {
		return line
	}
	const hexDigits = "0123456789ABCDEF"
	out := make([]byte, 0, len(line)+8)
	out = append(out, "Host: "...)
	for _, b := range val {
		if isValidHostByte(b) {
			out = append(out, b)
		} else {
			out = append(out, '%', hexDigits[b>>4], hexDigits[b&0x0f])
		}
	}
	return out
}

func isValidHostByte(b byte) bool {
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '-', '.', '_', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '[', ']', '%':
		return true
	}
	return false
}

// readRaw reads bytes from the underlying connection, decrypting when upgraded.
func (c *conn) readRaw(b []byte) (int, error) {
	c.smu.Lock()
	if c.s != nil {
		c.ss = c.s
		c.s = nil
	}
	c.smu.Unlock()

	if c.ss == nil {
		return c.Conn.Read(b)
	}

	if c.readBuf == nil {
		r := bufio.NewReader(c.Conn)
		buf, err := c.ss.Decrypt(r)
		if err != nil {
			if neterr, ok := err.(net.Error); ok && neterr.Timeout() {
				// Ignore timeout error #77
			} else if errors.Is(err, net.ErrClosed) {
				// Ignore close errors
			} else {
				log.Debug.Println("decryption failed:", err)
				c.Conn.Close()
			}
			return 0, err
		}

		c.readBuf = buf
	}

	n, err := c.readBuf.Read(b)

	if n < len(b) || err == io.EOF {
		c.readBuf = nil
	}

	return n, err
}

// Close unregisters the connection and closes the underlying net.Conn.
func (c *conn) Close() error {
	mux.Lock()
	addr := c.RemoteAddr().String()
	if cons[addr] == c {
		delete(cons, addr)
	}
	mux.Unlock()
	return c.Conn.Close()
}
