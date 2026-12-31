package viewstateutil

import "testing"

func FuzzViewState(f *testing.F) {
	f.Add("/wEPDwUKLTE2ODk5ODY4NGRk", []byte("0123456789ABCDEF0123456789ABCDEF01234567,0123456789ABCDEF\n# x\n"))
	f.Add("%2FwE=", []byte(",\n\x00"))
	f.Fuzz(func(t *testing.T, value string, keyFile []byte) {
		keys, _ := ParseMachineKeys(keyFile)
		if len(keys) > 20 {
			keys = keys[:20]
		}
		decoded, err := DecodeViewState(value)
		if err != nil {
			return
		}
		_ = IsSerialized(decoded)
		_, _ = CrackLegacy(decoded, []byte{1, 2, 3, 4}, keys)
		_, _ = CrackLegacy(decoded, nil, keys)
	})
}
