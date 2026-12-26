package dmarc

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
)

func domainExists(domain string, options *LookupOptions) (bool, error) {
	lookup := existsInDNS
	if options != nil && options.DomainExists != nil {
		lookup = options.DomainExists
	}
	exists, err := lookup(domain)
	if err != nil {
		return false, lookupError("domain", err)
	}
	return exists, nil
}

// existsInDNS returns false if the DNS answers that a domain doesn't exist
// (NXDOMAIN, see RFC 9989 section 3.2.13). The net package reports this like an
// existing domain without the requested records, so the answer is taken from the
// connection to the DNS server.
func existsInDNS(domain string) (bool, error) {
	var conn *dnsConn
	resolver := net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dial := net.DefaultResolver.Dial
			if dial == nil {
				dial = new(net.Dialer).DialContext
			}
			c, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			conn = &dnsConn{Conn: c}
			if pc, ok := c.(net.PacketConn); ok {
				return dnsPacketConn{conn, pc}, nil
			}
			return conn, nil
		},
	}

	_, err := resolver.LookupTXT(context.Background(), domain+".")
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
		// Invalid names are rejected without a connection
		return conn != nil && !conn.isNXDomain(), nil
	}
	return err == nil, err
}

// dnsConn is a connection to a DNS server which keeps the response.
type dnsConn struct {
	net.Conn
	response []byte // starts with the length, as in a stream
}

func (c *dnsConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.response = append(c.response, b[:n]...)
	return n, err
}

// isNXDomain returns true if the response denies the existence of the domain. If
// there's an answer, the domain is an alias (CNAME), and it's the target of that
// which doesn't exist (RFC 6604 section 3).
func (c *dnsConn) isNXDomain() bool {
	const lengthSize, headerSize, nxdomain = 2, 12, 3
	if len(c.response) < lengthSize+headerSize {
		return false
	}
	header := c.response[lengthSize:]
	code, answers := header[3]&0xf, binary.BigEndian.Uint16(header[6:])
	return code == nxdomain && answers == 0
}

// dnsPacketConn is a dnsConn for UDP, which the resolver recognizes by the
// methods of net.PacketConn. Each packet is a response without a length. The
// last one counts, since the resolver ignores those which don't match its query.
type dnsPacketConn struct {
	*dnsConn
	net.PacketConn
}

func (c dnsPacketConn) Read(b []byte) (int, error) {
	c.response = make([]byte, 2)
	return c.dnsConn.Read(b)
}
