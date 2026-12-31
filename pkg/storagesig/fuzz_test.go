package storagesig

import "testing"

func FuzzListing(f *testing.F) {
	for _, s := range []string{
		"", `<ListBucketResult><Contents><Key>a/b.txt</Key></Contents>`, "<Key></Key><Key>", `{"kind":"storage#objects","items":[{"name":"a"}]}`,
		"https://b.s3.amazonaws.com/a?x https://storage.googleapis.com//", "\u023a<Name>\xff</Name>",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		_, _ = StrongListing(body)
		if keys := ListingKeys(body, 10); len(keys) > 10 {
			t.Fatalf("%d keys past the cap", len(keys))
		}
		if urls := ExtractStorageURLs(body, 10); len(urls) > 10 {
			t.Fatalf("%d URLs past the cap", len(urls))
		}
		_, _, _ = LooksLikeStorageObjectPath(body), BucketPrefix(body), ObjectLeaf(body)
		_ = HostBucketKey(body)
	})
}
