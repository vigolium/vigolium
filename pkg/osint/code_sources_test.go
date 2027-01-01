package osint

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// everyHost sends the requests of a client to handler, whatever host they are for.
type everyHost struct{ handler http.HandlerFunc }

func (e everyHost) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	e.handler(w, r)
	resp := w.Result()
	resp.Request, resp.ContentLength = r, int64(w.Body.Len())
	return resp, nil
}

func codeSearch(t *testing.T, source, text string, handler http.HandlerFunc) *Result[CodeMatch] {
	t.Helper()
	res, err := NewCodeClient(&http.Client{Transport: everyHost{handler}}, nil).
		CodeSearch(context.Background(), []string{text}, []string{source}, 1, nil)
	require.NoError(t, err)
	return res
}

func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for name, body := range files {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}))
		_, err := w.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	require.NoError(t, gz.Close())
	return b.Bytes()
}

func zipped(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, body := range files {
		f, err := w.Create(name)
		require.NoError(t, err)
		_, err = f.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return b.Bytes()
}

func TestSearchName(t *testing.T) {
	for in, want := range map[string]string{"api.example.co.uk": "example", "example.com": "example", "sk-proj-": "sk-proj-", "Example Inc": "Example Inc"} {
		assert.Equal(t, want, searchName(in), in)
	}
}

func TestLinesWith(t *testing.T) {
	assert.Empty(t, linesWith([]byte("nothing here"), "example.com"))
	assert.Equal(t, "a example.com example.com\nb example.com", linesWith([]byte("x\n a example.com example.com\r\ny\nb example.com"), "example.com"))
	long := strings.Repeat("a", 5000) + "example.com" + strings.Repeat("b", 5000)
	got := linesWith([]byte(long), "example.com")
	assert.Len(t, got, 2*snippetSide+len("example.com"))
	assert.Contains(t, got, "example.com")
}

// Files inside a package are searched; one that only mentions the text in its
// description has a row without a path, and one that mentions it nowhere has none.
func TestSearchNPM(t *testing.T) {
	res := codeSearch(t, "npm", "example.com", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/-/v1/search":
			assert.Equal(t, "example.com", r.URL.Query().Get("text"))
			_, _ = fmt.Fprint(w, `{"objects":[{"package":{"name":"@ex/sdk","version":"1.2.0","description":"sdk"}},
				{"package":{"name":"tool","version":"2.0.0","description":"for Example.com"}},{"package":{"name":"other","version":"3.0.0","description":"none"}},
				{"package":{"name":"gone","version":"4.0.0","description":"none"}}]}`)
		case "/@ex/sdk/-/sdk-1.2.0.tgz":
			_, _ = w.Write(tarball(t, map[string]string{"package/lib/a b.js": "x\nfetch('https://api.example.com')\n", "package/README.md": "hi"}))
		case "/tool/-/tool-2.0.0.tgz", "/other/-/other-3.0.0.tgz":
			_, _ = w.Write(tarball(t, map[string]string{"package/index.js": "nothing"}))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	assert.Equal(t, []CodeMatch{
		{Repo: "@ex/sdk@1.2.0", Path: "package/lib/a b.js", URL: "https://unpkg.com/@ex/sdk@1.2.0/lib/a%20b.js",
			Snippet: "fetch('https://api.example.com')", Source: "npm", Query: "example.com"},
		{Repo: "tool@2.0.0", URL: "https://www.npmjs.com/package/tool", Snippet: "for Example.com", Source: "npm", Query: "example.com"},
	}, res.Items)
	require.Len(t, res.Errors, 1)
	assert.Contains(t, res.Errors[0].Error, "1 of 4 packages could not be read, such as gone@4.0.0")
}

func TestSearchPyPI(t *testing.T) {
	res := codeSearch(t, "pypi", "example.com", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/simple/":
			_, _ = fmt.Fprint(w, `{"projects":[{"name":"unrelated"},{"name":"my-example"},{"name":"Example"}]}`)
		case "/pypi/Example/json":
			_, _ = fmt.Fprint(w, `{"info":{"version":"1.0","summary":"s"},"urls":[
				{"packagetype":"bdist_wheel","url":"https://files/packages/aa/w.whl","size":1},{"packagetype":"sdist","url":"https://files/packages/aa/s.tar.gz","size":9}]}`)
		case "/pypi/my-example/json":
			_, _ = fmt.Fprint(w, `{"info":{"version":"2.0","summary":"s"},"urls":[{"packagetype":"bdist_wheel","url":"https://files/packages/bb/w.whl","size":1}]}`)
		case "/packages/aa/s.tar.gz":
			_, _ = w.Write(tarball(t, map[string]string{"example-1.0/settings.py": "HOST='example.com'"}))
		case "/packages/bb/w.whl":
			_, _ = w.Write(zipped(t, map[string]string{"m/x.py": "u = 'example.com'"}))
		default:
			t.Errorf("asked for %s", r.URL)
		}
	})
	require.Empty(t, res.Errors)
	require.Len(t, res.Items, 2)
	assert.Equal(t, "https://inspector.pypi.io/project/Example/1.0/packages/aa/s.tar.gz/example-1.0/settings.py", res.Items[0].URL)
	assert.Equal(t, "m/x.py", res.Items[1].Path)
}

// The list of projects is about 10 MB, so the texts of a search share it.
func TestSearchPyPIListOnce(t *testing.T) {
	var lists atomic.Int32
	res, err := NewCodeClient(&http.Client{Transport: everyHost{func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/simple/", r.URL.Path)
		lists.Add(1)
		_, _ = fmt.Fprint(w, `{"projects":[{"name":"unrelated"}]}`)
	}}}, nil).CodeSearch(context.Background(), []string{"example.com", "example.org", "other.net"}, []string{"pypi"}, 1, nil)
	require.NoError(t, err)
	assert.Empty(t, res.Errors)
	assert.EqualValues(t, 1, lists.Load())
}

// The extension list is data in the page, and a package is a zip behind a header.
func TestSearchChromeWebStore(t *testing.T) {
	id := strings.Repeat("abcdefgh", 4)
	res := codeSearch(t, "chromewebstore", "example.com", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "clients2.google.com" {
			assert.Contains(t, r.URL.Query().Get("x"), id)
			_, _ = w.Write(append([]byte("Cr24\x03\x00\x00\x00header"), zipped(t, map[string]string{"bg.js": "'https://example.com/a'"})...))
			return
		}
		assert.Equal(t, "/search/example", r.URL.Path)
		_, _ = fmt.Fprintf(w, `<script>AF_initDataCallback({key: 'ds:1', hash: '2', data:[[[["%s","icon","Ext",5,4,"img","about"]]]], sideChannel: {}});</script>`, id)
	})
	require.Empty(t, res.Errors)
	assert.Equal(t, []CodeMatch{{Repo: "Ext", Path: "bg.js", URL: "https://chromewebstore.google.com/detail/" + id + "#bg.js",
		Snippet: "'https://example.com/a'", Source: "chromewebstore", Query: "example.com"}}, res.Items)
}

// A result page shows the first lines of a gist, so the others are downloaded.
func TestSearchGists(t *testing.T) {
	gist := func(path, code string) string {
		return `<div class="gist-snippet"><div class="gist-snippet-meta"><a href="/u">u</a><a href="` + path + `"><strong>f.txt</strong></a></div>
			<div class="js-gist-file-update-container"><table><tr><td class="blob-code">` + code + `</td></tr></table></div></div>`
	}
	res := codeSearch(t, "gists", "example.com", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search":
			assert.Equal(t, `"example.com"`, r.URL.Query().Get("q"))
			_, _ = fmt.Fprint(w, gist("/u/01", "a example.com")+gist("/u/02", "first lines")+gist("/u/03", "example com"))
		case "/gist/02/zip/HEAD":
			_, _ = w.Write(zipped(t, map[string]string{"02-HEAD/late.env": "HOST=example.com"}))
		case "/gist/03/zip/HEAD":
			_, _ = w.Write(zipped(t, map[string]string{"03-HEAD/f.txt": "example com"}))
		default:
			t.Errorf("asked for %s", r.URL)
		}
	})
	require.Empty(t, res.Errors)
	require.Len(t, res.Items, 2, "the third does not have the text")
	assert.Equal(t, CodeMatch{Repo: "u/01", Path: "f.txt", URL: "https://gist.github.com/u/01", Snippet: "a example.com", Source: "gists", Query: "example.com"}, res.Items[0])
	assert.Equal(t, "02-HEAD/late.env", res.Items[1].Path)

	res = codeSearch(t, "gists", "example.com", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "We couldn’t find any gists matching")
	})
	assert.Empty(t, res.Errors)
	res = codeSearch(t, "gists", "example.com", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "something else") })
	assert.Len(t, res.Errors, 1, "an unknown page is not an empty result")
}

// Each service's answer, the row it gives, and that a row which does not mention
// the text is dropped.
func TestOpenCodeSources(t *testing.T) {
	for _, tc := range []struct {
		source, path, answer string
		want                 CodeMatch
	}{
		{"githubrepos", "/search/repositories", `{"total_count":2,"items":[{"full_name":"o/example","html_url":"https://github.com/o/example","created_at":"2026","description":"d"},{"full_name":"o/z","html_url":"z"}]}`,
			CodeMatch{Repo: "o/example", URL: "https://github.com/o/example", Snippet: "created 2026 d"}},
		{"gitlab", "/api/v4/projects", `[{"path_with_namespace":"g/example","web_url":"https://gitlab.com/g/example","description":"a\nb"},{"path_with_namespace":"g/z","web_url":"z"}]`,
			CodeMatch{Repo: "g/example", URL: "https://gitlab.com/g/example", Snippet: "a b"}},
		{"bitbucket", "/2.0/repositories/example", `{"next":"https://elsewhere/","values":[{"full_name":"example/r","links":{"html":{"href":"https://bitbucket.org/example/r"}}}]}`,
			CodeMatch{Repo: "example/r", URL: "https://bitbucket.org/example/r"}},
		{"codeberg", "/api/v1/repos/search", `{"data":[{"full_name":"c/example","html_url":"https://codeberg.org/c/example"},{"full_name":"c/z","html_url":"z"}]}`,
			CodeMatch{Repo: "c/example", URL: "https://codeberg.org/c/example"}},
		{"gitee", "/v1/search/widget/wong1slagnlmzwvsu5ya", `{"hits":{"hits":[{"fields":{"title":["e/example"],"url":["https://gitee.com/e/example"],"description":["d"]}},{"fields":{"title":["z"],"url":["z"]}}]}}`,
			CodeMatch{Repo: "e/example", URL: "https://gitee.com/e/example", Snippet: "d"}},
		{"dockerhub", "/v2/search/repositories/", `{"results":[{"repo_name":"x/example","short_description":"d"},{"repo_name":"x/z"}]}`,
			CodeMatch{Repo: "x/example", URL: "https://hub.docker.com/r/x/example", Snippet: "d"}},
		{"stackoverflow", "/2.3/search/excerpts", `{"items":[{"title":"T &amp; U","question_id":1,"answer_id":2,"excerpt":"see <span class=\"highlight\">example.com</span>"},{"title":"example com","question_id":3}]}`,
			CodeMatch{Repo: "stackoverflow.com", Path: "T & U", URL: "https://stackoverflow.com/a/2", Snippet: "see example.com"}},
	} {
		t.Run(tc.source, func(t *testing.T) {
			res := codeSearch(t, tc.source, "example.com", func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, tc.path, r.URL.Path)
				_, _ = fmt.Fprint(w, tc.answer)
			})
			require.Empty(t, res.Errors)
			tc.want.Source, tc.want.Query = tc.source, "example.com"
			assert.Equal(t, []CodeMatch{tc.want}, res.Items)
		})
	}
}

func TestSearchHuggingFaceAndPostman(t *testing.T) {
	res := codeSearch(t, "huggingface", "example.com", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/search/full-text":
			_, _ = fmt.Fprint(w, `{"hits":[{"name":"o/d","type":"dataset","fileName":"a.md","formatted":{"fileContent":[{"text":"at "},{"text":"example.com"}]}},{"name":"o/z","type":"model","fileName":"b"}]}`)
		case "/api/spaces":
			_, _ = fmt.Fprint(w, `[{"id":"o/example"},{"id":"o/z"}]`)
		default:
			_, _ = fmt.Fprint(w, `[]`)
		}
	})
	require.Empty(t, res.Errors)
	require.Len(t, res.Items, 2)
	assert.Equal(t, "https://huggingface.co/datasets/o/d/blob/main/a.md", res.Items[0].URL)
	assert.Equal(t, "https://huggingface.co/spaces/o/example", res.Items[1].URL)

	res = codeSearch(t, "postman", "example.com", func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		if !strings.Contains(body.String(), "runtime.request") {
			_, _ = fmt.Fprint(w, `{"data":[]}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"data":[{"document":{"id":"1","entityType":"request","name":"Login","method":"POST","url":"https://api.example.com/login","publisherHandle":"team","workspaces":[{"name":"W","slug":"w"}]}},
			{"document":{"id":"2","entityType":"request","name":"Z","publisherHandle":"team","workspaces":[{"slug":"w"}]}}]}`)
	})
	require.Empty(t, res.Errors)
	require.Len(t, res.Items, 1)
	assert.Equal(t, "https://www.postman.com/team/w/request/1", res.Items[0].URL)
	assert.Equal(t, "POST https://api.example.com/login", res.Items[0].Snippet)
}
