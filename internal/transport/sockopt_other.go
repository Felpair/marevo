//go:build !linux

package transport

import "net"

func setSocketBuffers(c *net.UDPConn, size int) {
	_ = c.SetReadBuffer(size)
	_ = c.SetWriteBuffer(size)
}

func socketBuffers(*net.UDPConn) (int, int) { return 0, 0 }
