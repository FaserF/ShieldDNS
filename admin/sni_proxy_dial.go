package main

import (
	"bufio"
	"bytes"

	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

func handleGeoProxyStream(clientConn net.Conn, sni, proxyURL string, cfg *Config) {
	defer clientConn.Close()

	// Security check: ensure client IP is not in BlockedClients
	if host, _, err := net.SplitHostPort(clientConn.RemoteAddr().String()); err == nil && cfg != nil {
		for _, blocked := range cfg.BlockedClients {
			if blocked == host {
				return
			}
		}
	}

	targetAddr := net.JoinHostPort(sni, "443")
	upstreamConn, err := dialViaGeoProxy(targetAddr, proxyURL, 10*time.Second)
	if err != nil {
		slog.Warn("SNI Geo-Proxy upstream dial failed", "sni", sni, "proxy", proxyURL, "error", err)
		return
	}
	defer upstreamConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	copyHalfClose := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyHalfClose(upstreamConn, clientConn)
	go copyHalfClose(clientConn, upstreamConn)
	wg.Wait()
}

// dialViaGeoProxy connects to targetAddr ("host:443") either via HTTP CONNECT proxy, SOCKS5 proxy, or direct TCP.
func dialViaGeoProxy(targetAddr, proxyURL string, timeout time.Duration) (net.Conn, error) {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" || strings.HasPrefix(strings.ToLower(proxyURL), "interface://") {
		override := ""
		if len(proxyURL) >= len("interface://") {
			override = proxyURL[len("interface://"):]
		}
		return dialViaInterfaceOrDirect(targetAddr, override, timeout)
	}

	if !strings.Contains(proxyURL, "://") {
		proxyURL = "http://" + proxyURL
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", proxyURL, err)
	}

	scheme := strings.ToLower(u.Scheme)
	proxyHost := u.Host
	if !strings.Contains(proxyHost, ":") {
		if scheme == "socks5" || scheme == "socks5h" {
			proxyHost = net.JoinHostPort(proxyHost, "1080")
		} else {
			proxyHost = net.JoinHostPort(proxyHost, "8888")
		}
	}

	if scheme == "socks5" || scheme == "socks5h" {
		return dialSOCKS5(proxyHost, targetAddr, u.User, timeout)
	}

	// Default: HTTP CONNECT proxy (used by Gluetun HTTPPROXY=on on :8888, Privado, Mullvad, etc.)
	conn, err := net.DialTimeout("tcp", proxyHost, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if u.User != nil {
		pw, _ := u.User.Password()
		auth := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pw))
		reqStr += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", auth)
	}
	reqStr += "\r\n"

	if _, err := conn.Write([]byte(reqStr)); err != nil {
		conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT returned status %d (%s)", resp.StatusCode, resp.Status)
	}

	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		peeked, _ := io.ReadAll(io.LimitReader(br, int64(br.Buffered())))
		return &peekedConn{Conn: conn, peeked: bytes.NewReader(peeked)}, nil
	}
	return conn, nil
}

func dialSOCKS5(proxyHost, targetAddr string, authUser *url.Userinfo, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("SOCKS5 hostname exceeds 255 bytes")
	}
	if authUser != nil {
		pw, _ := authUser.Password()
		if len(authUser.Username()) > 255 || len(pw) > 255 {
			return nil, fmt.Errorf("SOCKS5 credentials exceed 255 bytes")
		}
	}

	conn, err := net.DialTimeout("tcp", proxyHost, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Greeting
	if authUser != nil {
		_, err = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	} else {
		_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 handshake failed")
	}
	if resp[1] == 0x02 && authUser != nil {
		user, pw := authUser.Username(), ""
		if p, ok := authUser.Password(); ok {
			pw = p
		}
		authReq := append(append([]byte{0x01, byte(len(user))}, []byte(user)...), byte(len(pw)))
		authReq = append(authReq, []byte(pw)...)
		if _, err := conn.Write(authReq); err != nil {
			conn.Close()
			return nil, err
		}
		if _, err := io.ReadFull(conn, resp); err != nil || resp[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("SOCKS5 authentication failed")
		}
	} else if resp[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 unsupported auth method %d", resp[1])
	}

	req := append(append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, []byte(host)...), byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect failed")
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 6
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			conn.Close()
			return nil, err
		}
		skip = int(lb[0]) + 2
	case 0x04:
		skip = 18
	}
	if skip > 0 {
		if _, err := io.ReadFull(conn, make([]byte, skip)); err != nil {
			conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
