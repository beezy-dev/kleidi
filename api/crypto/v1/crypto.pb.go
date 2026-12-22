// Code generated from api/crypto/v1/crypto.proto. DO NOT EDIT.

package cryptov1

import (
	"reflect"
	"sync"

	protoreflect "google.golang.org/protobuf/reflect/protoreflect"
	protoimpl "google.golang.org/protobuf/runtime/protoimpl"
)

const (
	_ = protoimpl.EnforceVersion(20 - protoimpl.MinVersion)
	_ = protoimpl.EnforceVersion(protoimpl.MaxVersion - 20)
)

// StatusRequest queries provider health and active key metadata.
type StatusRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *StatusRequest) Reset() {
	*x = StatusRequest{}
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *StatusRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*StatusRequest) ProtoMessage() {}

func (x *StatusRequest) ProtoReflect() protoreflect.Message {
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use StatusRequest.ProtoReflect.Descriptor instead.
func (*StatusRequest) Descriptor() ([]byte, []int) {
	return file_api_crypto_v1_crypto_proto_rawDescGZIP(), []int{0}
}

// StatusResponse reports provider version, health status, active key ID, and provider name.
type StatusResponse struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Version       string                 `protobuf:"bytes,1,opt,name=version,proto3" json:"version,omitempty"`
	Healthz       string                 `protobuf:"bytes,2,opt,name=healthz,proto3" json:"healthz,omitempty"`
	KeyId         string                 `protobuf:"bytes,3,opt,name=key_id,json=keyId,proto3" json:"key_id,omitempty"`
	Provider      string                 `protobuf:"bytes,4,opt,name=provider,proto3" json:"provider,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *StatusResponse) Reset() {
	*x = StatusResponse{}
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *StatusResponse) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*StatusResponse) ProtoMessage() {}

func (x *StatusResponse) ProtoReflect() protoreflect.Message {
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use StatusResponse.ProtoReflect.Descriptor instead.
func (*StatusResponse) Descriptor() ([]byte, []int) {
	return file_api_crypto_v1_crypto_proto_rawDescGZIP(), []int{1}
}

func (x *StatusResponse) GetVersion() string {
	if x != nil {
		return x.Version
	}
	return ""
}

func (x *StatusResponse) GetHealthz() string {
	if x != nil {
		return x.Healthz
	}
	return ""
}

func (x *StatusResponse) GetKeyId() string {
	if x != nil {
		return x.KeyId
	}
	return ""
}

func (x *StatusResponse) GetProvider() string {
	if x != nil {
		return x.Provider
	}
	return ""
}

// EncryptRequest carries plaintext bytes and an optional caller UID for trace correlation.
type EncryptRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Plaintext     []byte                 `protobuf:"bytes,1,opt,name=plaintext,proto3" json:"plaintext,omitempty"`
	Uid           string                 `protobuf:"bytes,2,opt,name=uid,proto3" json:"uid,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EncryptRequest) Reset() {
	*x = EncryptRequest{}
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EncryptRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EncryptRequest) ProtoMessage() {}

func (x *EncryptRequest) ProtoReflect() protoreflect.Message {
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EncryptRequest.ProtoReflect.Descriptor instead.
func (*EncryptRequest) Descriptor() ([]byte, []int) {
	return file_api_crypto_v1_crypto_proto_rawDescGZIP(), []int{2}
}

func (x *EncryptRequest) GetPlaintext() []byte {
	if x != nil {
		return x.Plaintext
	}
	return nil
}

func (x *EncryptRequest) GetUid() string {
	if x != nil {
		return x.Uid
	}
	return ""
}

// EncryptResponse carries the encrypted payload, active key ID, and provider annotations.
type EncryptResponse struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Ciphertext    []byte                 `protobuf:"bytes,1,opt,name=ciphertext,proto3" json:"ciphertext,omitempty"`
	KeyId         string                 `protobuf:"bytes,2,opt,name=key_id,json=keyId,proto3" json:"key_id,omitempty"`
	Annotations   map[string][]byte      `protobuf:"bytes,3,rep,name=annotations,proto3" json:"annotations,omitempty" protobuf_key:"bytes,1,opt,name=key" protobuf_val:"bytes,2,opt,name=value"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EncryptResponse) Reset() {
	*x = EncryptResponse{}
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EncryptResponse) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EncryptResponse) ProtoMessage() {}

func (x *EncryptResponse) ProtoReflect() protoreflect.Message {
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EncryptResponse.ProtoReflect.Descriptor instead.
func (*EncryptResponse) Descriptor() ([]byte, []int) {
	return file_api_crypto_v1_crypto_proto_rawDescGZIP(), []int{3}
}

func (x *EncryptResponse) GetCiphertext() []byte {
	if x != nil {
		return x.Ciphertext
	}
	return nil
}

func (x *EncryptResponse) GetKeyId() string {
	if x != nil {
		return x.KeyId
	}
	return ""
}

func (x *EncryptResponse) GetAnnotations() map[string][]byte {
	if x != nil {
		return x.Annotations
	}
	return nil
}

// DecryptRequest carries sealed bytes, key ID, provider annotations, and optional UID.
type DecryptRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Ciphertext    []byte                 `protobuf:"bytes,1,opt,name=ciphertext,proto3" json:"ciphertext,omitempty"`
	KeyId         string                 `protobuf:"bytes,2,opt,name=key_id,json=keyId,proto3" json:"key_id,omitempty"`
	Annotations   map[string][]byte      `protobuf:"bytes,3,rep,name=annotations,proto3" json:"annotations,omitempty" protobuf_key:"bytes,1,opt,name=key" protobuf_val:"bytes,2,opt,name=value"`
	Uid           string                 `protobuf:"bytes,4,opt,name=uid,proto3" json:"uid,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *DecryptRequest) Reset() {
	*x = DecryptRequest{}
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[4]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *DecryptRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*DecryptRequest) ProtoMessage() {}

func (x *DecryptRequest) ProtoReflect() protoreflect.Message {
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[4]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use DecryptRequest.ProtoReflect.Descriptor instead.
func (*DecryptRequest) Descriptor() ([]byte, []int) {
	return file_api_crypto_v1_crypto_proto_rawDescGZIP(), []int{4}
}

func (x *DecryptRequest) GetCiphertext() []byte {
	if x != nil {
		return x.Ciphertext
	}
	return nil
}

func (x *DecryptRequest) GetKeyId() string {
	if x != nil {
		return x.KeyId
	}
	return ""
}

func (x *DecryptRequest) GetAnnotations() map[string][]byte {
	if x != nil {
		return x.Annotations
	}
	return nil
}

func (x *DecryptRequest) GetUid() string {
	if x != nil {
		return x.Uid
	}
	return ""
}

// DecryptResponse returns the recovered plaintext bytes.
type DecryptResponse struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Plaintext     []byte                 `protobuf:"bytes,1,opt,name=plaintext,proto3" json:"plaintext,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *DecryptResponse) Reset() {
	*x = DecryptResponse{}
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[5]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *DecryptResponse) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*DecryptResponse) ProtoMessage() {}

func (x *DecryptResponse) ProtoReflect() protoreflect.Message {
	mi := &file_api_crypto_v1_crypto_proto_msgTypes[5]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use DecryptResponse.ProtoReflect.Descriptor instead.
func (*DecryptResponse) Descriptor() ([]byte, []int) {
	return file_api_crypto_v1_crypto_proto_rawDescGZIP(), []int{5}
}

func (x *DecryptResponse) GetPlaintext() []byte {
	if x != nil {
		return x.Plaintext
	}
	return nil
}

// File_api_crypto_v1_crypto_proto is the FileDescriptor for api/crypto/v1/crypto.proto.
var File_api_crypto_v1_crypto_proto protoreflect.FileDescriptor

const file_api_crypto_v1_crypto_proto_rawDesc = "\n\x1aapi/crypto/v1/crypto.proto\x12\x10kleidi.crypto.v1\"\x0f\n\rStatusRequest\"w\n\x0eStatusResponse\x12\x18\n\aversion\x18\x01 \x01(\tR\aversion\x12\x18\n\ahealthz\x18\x02 \x01(\tR\ahealthz\x12\x15\n\x06key_id\x18\x03 \x01(\tR\x05keyId\x12\x1a\n\bprovider\x18\x04 \x01(\tR\bprovider\"@\n\x0eEncryptRequest\x12\x1c\n\tplaintext\x18\x01 \x01(\fR\tplaintext\x12\x10\n\x03uid\x18\x02 \x01(\tR\x03uid\"\xde\x01\n\x0fEncryptResponse\x12\x1e\n\nciphertext\x18\x01 \x01(\fR\nciphertext\x12\x15\n\x06key_id\x18\x02 \x01(\tR\x05keyId\x12T\n\vannotations\x18\x03 \x03(\v22.kleidi.crypto.v1.EncryptResponse.AnnotationsEntryR\vannotations\x1a>\n\x10AnnotationsEntry\x12\x10\n\x03key\x18\x01 \x01(\tR\x03key\x12\x14\n\x05value\x18\x02 \x01(\fR\x05value:\x028\x01\"\xee\x01\n\x0eDecryptRequest\x12\x1e\n\nciphertext\x18\x01 \x01(\fR\nciphertext\x12\x15\n\x06key_id\x18\x02 \x01(\tR\x05keyId\x12S\n\vannotations\x18\x03 \x03(\v21.kleidi.crypto.v1.DecryptRequest.AnnotationsEntryR\vannotations\x12\x10\n\x03uid\x18\x04 \x01(\tR\x03uid\x1a>\n\x10AnnotationsEntry\x12\x10\n\x03key\x18\x01 \x01(\tR\x03key\x12\x14\n\x05value\x18\x02 \x01(\fR\x05value:\x028\x01\"/\n\x0fDecryptResponse\x12\x1c\n\tplaintext\x18\x01 \x01(\fR\tplaintext2\xfc\x01\n\rCryptoService\x12K\n\x06Status\x12\x1f.kleidi.crypto.v1.StatusRequest\x1a .kleidi.crypto.v1.StatusResponse\x12N\n\aEncrypt\x12 .kleidi.crypto.v1.EncryptRequest\x1a!.kleidi.crypto.v1.EncryptResponse\x12N\n\aDecrypt\x12 .kleidi.crypto.v1.DecryptRequest\x1a!.kleidi.crypto.v1.DecryptResponseB7Z5github.com/beezy-dev/kleidi/v2/api/crypto/v1;cryptov1b\x06proto3"

var (
	file_api_crypto_v1_crypto_proto_rawDescOnce sync.Once
	file_api_crypto_v1_crypto_proto_rawDescData []byte
)

func file_api_crypto_v1_crypto_proto_rawDescGZIP() []byte {
	file_api_crypto_v1_crypto_proto_rawDescOnce.Do(func() {
		file_api_crypto_v1_crypto_proto_rawDescData = protoimpl.X.CompressGZIP([]byte(file_api_crypto_v1_crypto_proto_rawDesc))
	})
	return file_api_crypto_v1_crypto_proto_rawDescData
}

var file_api_crypto_v1_crypto_proto_msgTypes = make([]protoimpl.MessageInfo, 8)
var file_api_crypto_v1_crypto_proto_goTypes = []any{
	(*StatusRequest)(nil),   // 0: kleidi.crypto.v1.StatusRequest
	(*StatusResponse)(nil),  // 1: kleidi.crypto.v1.StatusResponse
	(*EncryptRequest)(nil),  // 2: kleidi.crypto.v1.EncryptRequest
	(*EncryptResponse)(nil), // 3: kleidi.crypto.v1.EncryptResponse
	(*DecryptRequest)(nil),  // 4: kleidi.crypto.v1.DecryptRequest
	(*DecryptResponse)(nil), // 5: kleidi.crypto.v1.DecryptResponse
	nil,                     // 6: kleidi.crypto.v1.EncryptResponse.AnnotationsEntry
	nil,                     // 7: kleidi.crypto.v1.DecryptRequest.AnnotationsEntry
}
var file_api_crypto_v1_crypto_proto_depIdxs = []int32{
	6, // 0: kleidi.crypto.v1.EncryptResponse.annotations:type_name -> kleidi.crypto.v1.EncryptResponse.AnnotationsEntry
	7, // 1: kleidi.crypto.v1.DecryptRequest.annotations:type_name -> kleidi.crypto.v1.DecryptRequest.AnnotationsEntry
	0, // 2: kleidi.crypto.v1.CryptoService.Status:input_type -> kleidi.crypto.v1.StatusRequest
	2, // 3: kleidi.crypto.v1.CryptoService.Encrypt:input_type -> kleidi.crypto.v1.EncryptRequest
	4, // 4: kleidi.crypto.v1.CryptoService.Decrypt:input_type -> kleidi.crypto.v1.DecryptRequest
	1, // 5: kleidi.crypto.v1.CryptoService.Status:output_type -> kleidi.crypto.v1.StatusResponse
	3, // 6: kleidi.crypto.v1.CryptoService.Encrypt:output_type -> kleidi.crypto.v1.EncryptResponse
	5, // 7: kleidi.crypto.v1.CryptoService.Decrypt:output_type -> kleidi.crypto.v1.DecryptResponse
	5, // [5:8] is the sub-list for method output_type
	2, // [2:5] is the sub-list for method input_type
	2, // [2:2] is the sub-list for extension type_name
	2, // [2:2] is the sub-list for extension extendee
	0, // [0:2] is the sub-list for field type_name
}

func init() { file_api_crypto_v1_crypto_proto_init() }
func file_api_crypto_v1_crypto_proto_init() {
	if File_api_crypto_v1_crypto_proto != nil {
		return
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: []byte(file_api_crypto_v1_crypto_proto_rawDesc),
			NumEnums:      0,
			NumMessages:   8,
			NumExtensions: 0,
			NumServices:   1,
		},
		GoTypes:           file_api_crypto_v1_crypto_proto_goTypes,
		DependencyIndexes: file_api_crypto_v1_crypto_proto_depIdxs,
		MessageInfos:      file_api_crypto_v1_crypto_proto_msgTypes,
	}.Build()
	File_api_crypto_v1_crypto_proto = out.File
	file_api_crypto_v1_crypto_proto_goTypes = nil
	file_api_crypto_v1_crypto_proto_depIdxs = nil
}
