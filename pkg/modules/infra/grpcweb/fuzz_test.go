package grpcweb

import "testing"

func FuzzDecode(f *testing.F) {
	for _, s := range []string{
		"", "\x00\x00\x00\x00\x02ab\x80\x00\x00\x00\x0fgrpc-status: 0\r\n", "\x00\xff\xff\xff\xff",
		"\x32\x05\x0a\x03\x0a\x01a", "\x12\x01p\x32\x09\x0a\x01S\x12\x04\x0a\x02Me", "\x0a\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, ct := range []string{"application/grpc-web+proto", "application/grpc-web-text"} {
			frames, _ := DecodeBody(ct, body)
			_, _ = GRPCStatus(frames)
		}
		if resp, err := DecodeReflectionResponse(body); err == nil {
			_ = MergeServices(resp.Services, nil)
		}
		_, _ = DecodeFileDescriptorServices(body)
	})
}
