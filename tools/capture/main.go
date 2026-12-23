package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"syscall"
	"time"
)

func main() {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"x"}}
	der, _ := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	run := func(name string, cg, sg []tls.CurveID, max uint16) {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		go func() {
			c, _ := l.Accept()
			s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: sg})
			s.Handshake()
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}()
		d := net.Dialer{Control: func(_, _ string, r syscall.RawConn) error {
			return r.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1400) })
		}}
		c, err := d.Dial("tcp", l.Addr().String())
		if err != nil {
			panic(err)
		}
		tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true, CurvePreferences: cg, MaxVersion: max, NextProtos: []string{"h2", "http/1.1"}}).Handshake()
		time.Sleep(80 * time.Millisecond)
		c.Close()
	}
	x, pq := []tls.CurveID{tls.X25519}, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	run("hybrid.example.test", nil, nil, 0)
	run("fallback.example.test", pq, x, 0)
	run("classical.example.test", x, nil, 0)
	run("retry.example.test", []tls.CurveID{tls.X25519, tls.CurveP256}, []tls.CurveID{tls.CurveP256}, 0)
	run("legacy.example.test", x, nil, tls.VersionTLS12)
}
