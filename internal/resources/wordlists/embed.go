package wordlists

import "embed"

// wordlistsFS holds the bundled wordlists. Large lists may ship gzip-compressed
// as NAME.gz; read them through ReadList, which gunzips transparently, and
// materialize them through EnsureOnDisk, which writes the decompressed NAME.
// jwt.secrets.list stays in the tree as the editable source but only its .gz is
// embedded; after editing it, run `gzip -9nc jwt.secrets.list > jwt.secrets.list.gz`.
//
//go:embed *.txt aspnet.machinekeys.list *.gz
var wordlistsFS embed.FS
