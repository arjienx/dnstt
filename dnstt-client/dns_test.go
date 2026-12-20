package main

import (
	"bytes"
	"io"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func TestDNSResponsePayloadType(t *testing.T) {
	domain := dns.Name{[]byte("example"), []byte("com")}
	for _, rrType := range []uint16{dns.RRTypeTXT, dns.RRTypeNULL} {
		want := []byte("payload")
		data := want
		if rrType == dns.RRTypeTXT {
			data = dns.EncodeRDataTXT(want)
		}
		resp := &dns.Message{
			Flags: 0x8000,
			Answer: []dns.RR{{
				Name: domain,
				Type: rrType,
				Data: data,
			}},
		}
		got := dnsResponsePayload(resp, domain, rrType)
		if !bytes.Equal(got, want) {
			t.Errorf("type %d returned %q, want %q", rrType, got, want)
		}
	}
}

func TestParseRecordType(t *testing.T) {
	for _, test := range []struct {
		input string
		want  uint16
		ok    bool
	}{
		{"txt", dns.RRTypeTXT, true},
		{"TXT", dns.RRTypeTXT, true},
		{"null", dns.RRTypeNULL, true},
		{"NULL", dns.RRTypeNULL, true},
		{"A", 0, false},
	} {
		got, err := parseRecordType(test.input)
		if (err == nil) != test.ok || got != test.want {
			t.Errorf("parseRecordType(%q) = (%d, %v), want (%d, ok=%v)",
				test.input, got, err, test.want, test.ok)
		}
	}
}

func allPackets(buf []byte) ([][]byte, error) {
	var packets [][]byte
	r := bytes.NewReader(buf)
	for {
		p, err := nextPacket(r)
		if err != nil {
			return packets, err
		}
		packets = append(packets, p)
	}
}

func packetsEqual(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func TestNextPacket(t *testing.T) {
	for _, test := range []struct {
		input   string
		packets [][]byte
		err     error
	}{
		{"", [][]byte{}, io.EOF},
		{"\x00", [][]byte{}, io.ErrUnexpectedEOF},
		{"\x00\x00", [][]byte{{}}, io.EOF},
		{"\x00\x00\x00", [][]byte{{}}, io.ErrUnexpectedEOF},
		{"\x00\x01", [][]byte{}, io.ErrUnexpectedEOF},
		{"\x00\x05hello\x00\x05world", [][]byte{[]byte("hello"), []byte("world")}, io.EOF},
	} {
		packets, err := allPackets([]byte(test.input))
		if !packetsEqual(packets, test.packets) || err != test.err {
			t.Errorf("%x\nreturned %x %v\nexpected %x %v",
				test.input, packets, err, test.packets, test.err)
		}
	}
}
