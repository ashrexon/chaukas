package audit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Listener struct {
	Address     string
	Fingerprint string
	Broker      *Broker
	server      *http.Server
	listener    net.Listener
	closeOnce   sync.Once
}

// StartListener binds exactly one numeric address. It never uses a wildcard host.
func StartListener(ip net.IP) (*Listener, error) {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
		return nil, net.InvalidAddrError("hub address must be a selected non-loopback unicast interface address")
	}
	base, err := makeCertificate(ip)
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		return nil, err
	}
	broker := NewBroker()
	server := &http.Server{
		Handler:           broker.Handler(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{base}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	tlsListener := tls.NewListener(tcp, server.TLSConfig)
	result := &Listener{Address: tcp.Addr().String(), Fingerprint: Fingerprint(base.Certificate[0]), Broker: broker, server: server, listener: tlsListener}
	go func() { _ = server.Serve(tlsListener) }()
	return result, nil
}

func (l *Listener) Close() error {
	if l == nil || l.server == nil {
		return nil
	}
	var closeErr error
	l.closeOnce.Do(func() {
		l.Broker.Invalidate()
		closeErr = l.server.Close()
		l.server.TLSConfig = nil
		l.listener = nil
	})
	return closeErr
}

func makeCertificate(ip net.IP) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(12 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{ip}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: template}, nil
}

type Invite struct {
	Address, Fingerprint, Secret, Code string
	Expires                            time.Time
}

func (l *Listener) NewInvite() (Invite, error) {
	secret, expires, err := l.Broker.NewInvite()
	if err != nil {
		return Invite{}, err
	}
	code, err := InviteCode(l.Address, l.Fingerprint, secret)
	if err != nil {
		return Invite{}, err
	}
	return Invite{Address: l.Address, Fingerprint: l.Fingerprint, Secret: secret, Code: code, Expires: expires}, nil
}

type ParsedInvite struct{ Endpoint, Fingerprint, Secret string }

func ParseInvite(code string) (ParsedInvite, error) {
	var out ParsedInvite
	u, err := url.Parse(strings.TrimSpace(code))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Path != "" {
		return out, net.InvalidAddrError("invalid invitation endpoint")
	}
	host, port, err := net.SplitHostPort(u.Host)
	portNumber, portErr := strconv.Atoi(port)
	if err != nil || net.ParseIP(host) == nil || portErr != nil || portNumber < 1 || portNumber > 65535 {
		return out, net.InvalidAddrError("invitation must use a numeric hub IP and valid port")
	}
	parts := strings.Split(u.Fragment, ".")
	if len(parts) != 2 || len(parts[0]) != 64 || len(parts[1]) != 43 {
		return out, net.InvalidAddrError("invalid invitation fingerprint or secret")
	}
	if _, err := hexDecode(parts[0]); err != nil {
		return out, net.InvalidAddrError("invalid hub fingerprint")
	}
	out.Endpoint = "https://" + u.Host
	out.Fingerprint = strings.ToLower(parts[0])
	out.Secret = parts[1]
	return out, nil
}

func hexDecode(s string) ([]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return nil, net.InvalidAddrError("invalid fingerprint")
	}
	for i := 0; i < len(out); i++ {
		a, ok := fromHex(s[i*2])
		if !ok {
			return nil, net.InvalidAddrError("invalid fingerprint")
		}
		b, ok := fromHex(s[i*2+1])
		if !ok {
			return nil, net.InvalidAddrError("invalid fingerprint")
		}
		out[i] = a<<4 | b
	}
	return out[:], nil
}
func fromHex(v byte) (byte, bool) {
	switch {
	case v >= '0' && v <= '9':
		return v - '0', true
	case v >= 'a' && v <= 'f':
		return v - 'a' + 10, true
	case v >= 'A' && v <= 'F':
		return v - 'A' + 10, true
	}
	return 0, false
}

func PinnedClient(parsed ParsedInvite, timeout time.Duration) (*http.Client, error) {
	want, err := hexDecode(parsed.Fingerprint)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, InsecureSkipVerify: true,
		// Verification is replaced by an exact SHA-256 pin in VerifyConnection below.
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) != 1 {
				return net.InvalidAddrError("hub TLS certificate is not the pinned certificate")
			}
			got, err := hexDecode(Fingerprint(state.PeerCertificates[0].Raw))
			if err != nil || len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1 {
				return net.InvalidAddrError("hub TLS fingerprint does not match invitation")
			}
			return nil
		},
	}}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
