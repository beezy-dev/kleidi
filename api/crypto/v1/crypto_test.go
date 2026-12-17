package cryptov1

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestProtoMarshalRoundTripAndDescriptor(t *testing.T) {
	if File_api_crypto_v1_crypto_proto == nil {
		t.Fatal("File_api_crypto_v1_crypto_proto must not be nil")
	}
	if File_api_crypto_v1_crypto_proto.Services().Len() != 1 {
		t.Fatalf("expected 1 service descriptor, got %d", File_api_crypto_v1_crypto_proto.Services().Len())
	}

	messages := []proto.Message{
		&StatusRequest{},
		&StatusResponse{Version: "v1", Healthz: "ok", KeyId: "key-1", Provider: "tpm2"},
		&EncryptRequest{Plaintext: []byte{0x00, 0x01, 0xfe, 0xff}, Uid: "req-1"},
		&EncryptResponse{
			Ciphertext: []byte("sealed-bytes"),
			KeyId:      "key-1",
			Annotations: map[string][]byte{
				"v2.kleidi.beezy.dev": []byte("1"),
			},
		},
		&DecryptRequest{
			Ciphertext: []byte("sealed-bytes"),
			KeyId:      "key-1",
			Annotations: map[string][]byte{
				"v2.kleidi.beezy.dev": []byte("1"),
			},
			Uid: "req-2",
		},
		&DecryptResponse{Plaintext: []byte("hello world")},
	}

	for _, msg := range messages {
		wire, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("proto.Marshal(%T) failed: %v", msg, err)
		}
		out := msg.ProtoReflect().New().Interface()
		if err := proto.Unmarshal(wire, out); err != nil {
			t.Fatalf("proto.Unmarshal(%T) failed: %v", msg, err)
		}
		if !proto.Equal(msg, out) {
			t.Fatalf("round-trip mismatch for %T:\ngot:  %v\nwant: %v", msg, out, msg)
		}
	}

	// Verify binary field fidelity on EncryptRequest.
	in := &EncryptRequest{Plaintext: []byte{0, 255, 1, 2, 128}, Uid: "bin"}
	wire, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var got EncryptRequest
	if err := proto.Unmarshal(wire, &got); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !bytes.Equal(got.GetPlaintext(), in.GetPlaintext()) || got.GetUid() != "bin" {
		t.Fatalf("unexpected decoded EncryptRequest: %+v", &got)
	}
}
