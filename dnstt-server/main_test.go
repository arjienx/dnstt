package main

import (
	"bytes"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func TestResponseForTXTAndNULL(t *testing.T) {
	for _, rrType := range []uint16{dns.RRTypeTXT, dns.RRTypeNULL} {
		name := dns.Name{[]byte("aaaaaaaaaaaaaaaa"), []byte("example"), []byte("com")}
		query := &dns.Message{
			Flags: 0x0100,
			Question: []dns.Question{{
				Name:  name,
				Type:  rrType,
				Class: dns.ClassIN,
			}},
			Additional: []dns.RR{{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: 1232,
			}},
		}
		payload := make([]byte, base32Encoding.DecodedLen(16))
		n, err := base32Encoding.Decode(payload, []byte("AAAAAAAAAAAAAAAA"))
		if err != nil {
			t.Fatal(err)
		}
		payload = payload[:n]
		_, got := responseFor(query, dns.Name{[]byte("example"), []byte("com")})
		if !bytes.Equal(got, payload) {
			t.Errorf("type %d returned payload %x, want %x", rrType, got, payload)
		}
	}
}
