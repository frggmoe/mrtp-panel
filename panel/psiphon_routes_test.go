package panel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPsiphonDoHQueryForwardsDNSMessage(t *testing.T) {
	query := make([]byte, 12)
	query[0], query[1], query[2] = 0x12, 0x34, 0x01
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost ||
			r.Header.Get("Content-Type") != "application/dns-message" ||
			r.Header.Get("Accept") != "application/dns-message" {
			t.Errorf("unexpected DoH request: method=%q headers=%v", r.Method, r.Header)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read DNS query: %v", err)
		}
		if !bytes.Equal(body, query) {
			t.Errorf("DoH body = %v, want %v", body, query)
		}
		response := append([]byte(nil), query...)
		response[2] = 0x81
		_, _ = w.Write(response)
	}))
	defer server.Close()

	response, err := psiphonDoHQuery(context.Background(), server.Client(), server.URL, query)
	if err != nil {
		t.Fatal(err)
	}
	if len(response) != len(query) || response[0] != query[0] || response[1] != query[1] {
		t.Fatalf("unexpected DNS response: %v", response)
	}
}

func TestDNSServFailKeepsRequestIDAndQuestion(t *testing.T) {
	query := make([]byte, 24)
	query[0], query[1], query[2] = 0xab, 0xcd, 0x01
	query[12] = 0x05
	response := dnsServFail(query)
	if response == nil || response[0] != query[0] || response[1] != query[1] ||
		!bytes.Equal(response[12:], query[12:]) {
		t.Fatalf("SERVFAIL did not preserve the request ID and question: %v", response)
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	if flags&0x8000 == 0 || flags&0x000f != 2 {
		t.Fatalf("expected a DNS SERVFAIL response, flags=%04x", flags)
	}
	if binary.BigEndian.Uint16(response[6:8]) != 0 ||
		binary.BigEndian.Uint16(response[8:10]) != 0 ||
		binary.BigEndian.Uint16(response[10:12]) != 0 {
		t.Fatal("SERVFAIL response must not contain answer or additional records")
	}
}
