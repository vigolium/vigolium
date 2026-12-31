package osint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// codeSource is a source of CodeSearch that needs no key. q.domain is the text
// searched for, whether or not it is a domain.
type codeSource struct {
	name string
	// every is the shortest time between two requests, across all texts.
	every time.Duration
	fetch func(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error
}

// textsAtOnce is how many texts one codeSource looks up at once.
const textsAtOnce = 3

// openCodeSources are asked next to grep.app, Sourcegraph and GitHub's code
// search. Services that find names rather than text are asked for the company part
// of a domain (see searchName); every row they give is checked to mention it.
var openCodeSources = []codeSource{
	{name: "gists", every: time.Second, fetch: searchGists},
	{name: "githubrepos", every: 6 * time.Second, fetch: searchGitHubRepos},
	{name: "gitlab", every: 200 * time.Millisecond, fetch: searchGitLab},
	{name: "bitbucket", every: 500 * time.Millisecond, fetch: searchBitbucket},
	{name: "codeberg", every: time.Second, fetch: searchCodeberg},
	{name: "gitee", every: time.Second, fetch: searchGitee},
	{name: "npm", fetch: searchNPM},
	{name: "pypi", fetch: searchPyPI},
	{name: "dockerhub", every: 200 * time.Millisecond, fetch: searchDockerHub},
	{name: "huggingface", every: 500 * time.Millisecond, fetch: searchHuggingFace},
	{name: "postman", every: 300 * time.Millisecond, fetch: searchPostman},
	{name: "stackoverflow", every: 200 * time.Millisecond, fetch: searchStackOverflow},
	{name: "chromewebstore", every: 200 * time.Millisecond, fetch: searchChromeWebStore},
}

func codeSourceNames() []string {
	names := []string{"grepapp", "sourcegraph", "github"}
	for _, s := range openCodeSources {
		names = append(names, s.name)
	}
	return names
}

// searchName is what to ask a service that only knows names: "example" for
// api.example.com, and any other text as it is.
func searchName(text string) string {
	if apex := registrable(normalizeHost(text)); apex != "" {
		name, _, _ := strings.Cut(apex, ".")
		return name
	}
	return text
}

func containsFold(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

func anyContains(text string, fields ...string) bool {
	return slices.ContainsFunc(fields, func(f string) bool { return containsFold(f, text) })
}

const (
	snippetLines = 3
	// snippetSide is how much of a long line is kept on each side of the text.
	snippetSide = 100
)

// linesWith returns the first lines of body that contain text, long ones cut
// around it, or "" when there is none.
func linesWith(body, text []byte) string {
	if len(text) == 0 {
		return ""
	}
	var out []string
	for len(out) < snippetLines {
		i := bytes.Index(body, text)
		if i < 0 {
			break
		}
		start := max(bytes.LastIndexByte(body[:i], '\n')+1, i-snippetSide)
		end := i + len(text)
		next := len(body)
		if n := bytes.IndexByte(body[end:], '\n'); n >= 0 {
			next = end + n
		}
		line := strings.ToValidUTF8(string(body[start:min(next, end+snippetSide)]), "")
		line = strings.Map(func(r rune) rune {
			if r < ' ' && r != '\t' {
				return -1
			}
			return r
		}, line)
		out = append(out, strings.TrimSpace(line))
		body = body[next:]
	}
	return strings.Join(out, "\n")
}

// oneLine makes a description fit a snippet.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 3*snippetSide {
		s = string(r[:3*snippetSide])
	}
	return s
}

// askJSON waits for the source's turn and asks, again after a rate limit or a
// server error that may pass.
func askJSON(ctx context.Context, q *sourceQuery, rawURL string, headers map[string]string, out any) error {
	if err := q.pace.wait(ctx); err != nil {
		return err
	}
	return getJSONRetry(ctx, q.http, rawURL, headers, out, retryPolicy{attempts: 2, limitWait: 3 * time.Second, errorWait: time.Second})
}

// --- code hosts ---

const gistsPerPage = 10

// searchGists reads the result pages of gist.github.com, which GitHub's API has
// no search for. They show the first lines of a gist only, so the ones without the
// text there are downloaded.
func searchGists(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	const site = "https://gist.github.com"
	files := *q
	files.pace = &pacer{every: 100 * time.Millisecond}
	return eachPage(q, 1, maxPages, func(page int) (bool, error) {
		body, err := q.get(ctx, site+"/search?"+url.Values{"q": {`"` + q.domain + `"`}, "p": {strconv.Itoa(page)}}.Encode(),
			map[string]string{"User-Agent": httpmsg.BuiltinUserAgent})
		if err != nil {
			return true, err
		}
		doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
		if err != nil {
			return true, err
		}
		gists := doc.Find(".gist-snippet")
		if gists.Length() == 0 {
			if strings.Contains(doc.Text(), "find any gists") {
				return true, nil
			}
			return true, errUnexpectedAnswer
		}
		var rest []archive
		gists.Each(func(_ int, s *goquery.Selection) {
			link := s.Find(".gist-snippet-meta a:has(strong)").First()
			href, _ := link.Attr("href")
			code := s.Find(".js-gist-file-update-container")
			var text strings.Builder
			if lines := code.Find("td.blob-code"); lines.Length() > 0 {
				lines.Each(func(_ int, l *goquery.Selection) { text.WriteString(l.Text() + "\n") })
			} else {
				text.WriteString(code.Text())
			}
			if href == "" {
				return
			}
			gist := strings.Trim(href, "/")
			if snippet := linesWith([]byte(text.String()), []byte(q.domain)); snippet != "" {
				emit(CodeMatch{Repo: gist, Path: strings.TrimSpace(link.Text()), URL: site + href, Snippet: snippet})
				return
			}
			_, id, _ := strings.Cut(gist, "/")
			rest = append(rest, archive{repo: gist, page: site + href, url: "https://codeload.github.com/gist/" + id + "/zip/HEAD",
				file: func(string) string { return site + href }})
		})
		// The search ignores punctuation, so some of these do not have it at all.
		return gists.Length() < gistsPerPage, searchArchives(ctx, &files, rest, emit)
	})
}

// searchGitHubRepos searches repository names and descriptions, the most recently
// pushed first. GitHub's own qualifiers work: "org:example" lists an
// organization's repositories.
func searchGitHubRepos(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	const perPage = 100
	name := searchName(q.domain)
	terms, qualified := name+" in:name,description", false
	if strings.Contains(name, ":") {
		terms, qualified = name, true
	}
	for page := 1; page <= min(maxPages, 1000/perPage); page++ {
		var d struct {
			Total int `json:"total_count"`
			Items []struct {
				FullName    string `json:"full_name"`
				HTMLURL     string `json:"html_url"`
				Description string `json:"description"`
				CreatedAt   string `json:"created_at"`
			} `json:"items"`
		}
		if err := askJSON(ctx, q, "https://api.github.com/search/repositories?"+url.Values{
			"q": {terms}, "sort": {"updated"}, "per_page": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)},
		}.Encode(), map[string]string{"Accept": "application/vnd.github+json"}, &d); err != nil {
			return err
		}
		for _, r := range d.Items {
			if qualified || anyContains(name, r.FullName, r.Description) {
				emit(CodeMatch{Repo: r.FullName, URL: r.HTMLURL, Snippet: oneLine("created " + r.CreatedAt + " " + r.Description)})
			}
		}
		if page*perPage >= d.Total {
			break
		}
	}
	return nil
}

// searchGitLab searches project names, paths and descriptions. Searching code
// takes an account.
func searchGitLab(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	const perPage = 100
	name := searchName(q.domain)
	return eachPage(q, 1, maxPages, func(page int) (bool, error) {
		var projects []struct {
			Path        string `json:"path_with_namespace"`
			WebURL      string `json:"web_url"`
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if err := askJSON(ctx, q, "https://gitlab.com/api/v4/projects?"+url.Values{
			"search": {name}, "simple": {"true"}, "order_by": {"last_activity_at"},
			"per_page": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)},
		}.Encode(), nil, &projects); err != nil {
			return true, err
		}
		for _, p := range projects {
			if anyContains(name, p.Path, p.Name, p.Description) {
				emit(CodeMatch{Repo: p.Path, URL: p.WebURL, Snippet: oneLine(p.Description)})
			}
		}
		return len(projects) < perPage, nil
	})
}

var bitbucketWorkspace = regexp.MustCompile(`^[a-z0-9_-]+$`)

// searchBitbucket lists the public repositories of the workspace with the name.
// Bitbucket's search takes an account.
func searchBitbucket(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	name := strings.ToLower(searchName(q.domain))
	if !bitbucketWorkspace.MatchString(name) {
		return nil
	}
	next := "https://api.bitbucket.org/2.0/repositories/" + name + "?" + url.Values{
		"pagelen": {"100"}, "fields": {"next,values.full_name,values.description,values.links.html.href"},
	}.Encode()
	for range maxPages {
		var d struct {
			Next   string `json:"next"`
			Values []struct {
				FullName    string `json:"full_name"`
				Description string `json:"description"`
				Links       struct {
					HTML struct {
						Href string `json:"href"`
					} `json:"html"`
				} `json:"links"`
			} `json:"values"`
		}
		err := askJSON(ctx, q, next, nil, &d)
		if statusCode(err) == http.StatusNotFound {
			return nil // no such workspace
		}
		if err != nil {
			return err
		}
		for _, r := range d.Values {
			emit(CodeMatch{Repo: r.FullName, URL: r.Links.HTML.Href, Snippet: oneLine(r.Description)})
		}
		// The next page is taken from the answer, so it has to stay on the host.
		if next = d.Next; !strings.HasPrefix(next, "https://api.bitbucket.org/") {
			return nil
		}
	}
	return nil
}

func searchCodeberg(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	return searchGitea(ctx, q, "https://codeberg.org", maxPages, emit)
}

// searchGitea searches the repository names and descriptions of a Gitea or
// Forgejo site.
func searchGitea(ctx context.Context, q *sourceQuery, site string, maxPages int, emit func(CodeMatch)) error {
	const perPage = 50
	name := searchName(q.domain)
	return eachPage(q, 1, maxPages, func(page int) (bool, error) {
		var d struct {
			Data []struct {
				FullName    string `json:"full_name"`
				HTMLURL     string `json:"html_url"`
				Description string `json:"description"`
			} `json:"data"`
		}
		if err := q.getJSON(ctx, site+"/api/v1/repos/search?"+url.Values{
			"q": {name}, "includeDesc": {"true"}, "sort": {"updated"}, "order": {"desc"},
			"limit": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)},
		}.Encode(), nil, &d); err != nil {
			return true, err
		}
		for _, r := range d.Data {
			if anyContains(name, r.FullName, r.Description) {
				emit(CodeMatch{Repo: r.FullName, URL: r.HTMLURL, Snippet: oneLine(r.Description)})
			}
		}
		return len(d.Data) < perPage, nil
	})
}

// searchGitee asks the service behind so.gitee.com, under the public id that page
// uses.
func searchGitee(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	const perPage = 100
	name := searchName(q.domain)
	return eachPage(q, 0, maxPages-1, func(page int) (bool, error) {
		var d struct {
			Hits struct {
				Hits []struct {
					Fields struct {
						Title       []string `json:"title"`
						URL         []string `json:"url"`
						Description []string `json:"description"`
					} `json:"fields"`
				} `json:"hits"`
			} `json:"hits"`
		}
		// It answers 503 now and then.
		if err := askJSON(ctx, q, "https://so.gitee.com/v1/search/widget/wong1slagnlmzwvsu5ya?"+url.Values{
			"q": {name}, "from": {strconv.Itoa(page * perPage)}, "size": {strconv.Itoa(perPage)},
		}.Encode(), map[string]string{"User-Agent": httpmsg.BuiltinUserAgent}, &d); err != nil {
			return true, err
		}
		for _, h := range d.Hits.Hits {
			title, link, about := strings.Join(h.Fields.Title, " "), strings.Join(h.Fields.URL, ""), strings.Join(h.Fields.Description, " ")
			if link != "" && anyContains(name, title, link, about) {
				emit(CodeMatch{Repo: title, URL: link, Snippet: oneLine(about)})
			}
		}
		return len(d.Hits.Hits) < perPage, nil
	})
}

// --- packages and images ---

// packagesPerPage is how many packages are downloaded and read per result page.
const packagesPerPage = 25

// searchNPM reads the published files of the packages the registry finds.
func searchNPM(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	var d struct {
		Objects []struct {
			Package struct {
				Name        string `json:"name"`
				Version     string `json:"version"`
				Description string `json:"description"`
			} `json:"package"`
		} `json:"objects"`
	}
	// The registry gives at most 250 at a time.
	if err := askJSON(ctx, q, "https://registry.npmjs.org/-/v1/search?"+url.Values{
		"text": {q.domain}, "size": {strconv.Itoa(min(250, packagesPerPage*maxPages))},
	}.Encode(), nil, &d); err != nil {
		return err
	}
	var in []archive
	for _, o := range d.Objects {
		p := o.Package
		_, file, scoped := strings.Cut(p.Name, "/")
		if !scoped {
			file = p.Name
		}
		in = append(in, archive{
			repo: p.Name + "@" + p.Version, page: "https://www.npmjs.com/package/" + p.Name, about: p.Description,
			url: fmt.Sprintf("https://registry.npmjs.org/%s/-/%s-%s.tgz", p.Name, file, p.Version),
			file: func(path string) string {
				// Everything is inside one folder, usually named "package".
				_, path, _ = strings.Cut(path, "/")
				return "https://unpkg.com/" + p.Name + "@" + p.Version + "/" + (&url.URL{Path: path}).EscapedPath()
			},
		})
	}
	return searchArchives(ctx, q, in, emit)
}

// searchPyPI reads the latest release of the projects named after the text. PyPI
// has no search for programs, so the names come from its full list.
func searchPyPI(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	name := strings.ToLower(searchName(q.domain))
	var index struct {
		Projects []struct {
			Name string `json:"name"`
		} `json:"projects"`
	}
	// The list is one request for about 10 MB.
	if err := askJSON(ctx, q, "https://pypi.org/simple/", map[string]string{"Accept": "application/vnd.pypi.simple.v1+json"}, &index); err != nil {
		return err
	}
	if len(index.Projects) == 0 {
		return errUnexpectedAnswer
	}
	var names []string
	for _, p := range index.Projects {
		if containsFold(p.Name, name) {
			names = append(names, p.Name)
		}
	}
	// The name itself, then names that start with it, then the shortest.
	rank := func(s string) int {
		switch s = strings.ToLower(s); {
		case s == name:
			return 0
		case strings.HasPrefix(s, name):
			return 1
		}
		return 2
	}
	slices.SortStableFunc(names, func(a, b string) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return len(a) - len(b)
	})
	names = names[:min(len(names), packagesPerPage*maxPages)]

	in := make([]archive, len(names))
	for i, n := range names {
		in[i] = archive{repo: n, page: "https://pypi.org/project/" + n + "/", find: func(a *archive) error {
			var d struct {
				Info struct {
					Version string `json:"version"`
					Summary string `json:"summary"`
				} `json:"info"`
				URLs []struct {
					Type string `json:"packagetype"`
					URL  string `json:"url"`
					Size int64  `json:"size"`
				} `json:"urls"`
			}
			if err := askJSON(ctx, q, "https://pypi.org/pypi/"+url.PathEscape(n)+"/json", nil, &d); err != nil {
				if statusCode(err) == http.StatusNotFound {
					return nil // every release was withdrawn
				}
				return err
			}
			a.repo, a.about = n+"@"+d.Info.Version, d.Info.Summary
			// The source archive has the tests and settings a wheel leaves out.
			var size int64
			for _, u := range d.URLs {
				if source := u.Type == "sdist"; source || a.url == "" || (u.Size < size && !strings.HasSuffix(a.url, ".gz")) {
					a.url, size = u.URL, u.Size
				}
			}
			if _, rest, ok := strings.Cut(a.url, "/packages/"); ok {
				a.file = func(path string) string {
					return "https://inspector.pypi.io/project/" + n + "/" + d.Info.Version + "/packages/" + rest + "/" + (&url.URL{Path: path}).EscapedPath()
				}
			}
			return nil
		}}
	}
	return searchArchives(ctx, q, in, emit)
}

// searchDockerHub searches image names and descriptions.
func searchDockerHub(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	const perPage = 100
	name := searchName(q.domain)
	return eachPage(q, 1, maxPages, func(page int) (bool, error) {
		var d struct {
			Results []struct {
				Name        string `json:"repo_name"`
				Description string `json:"short_description"`
				Official    bool   `json:"is_official"`
			} `json:"results"`
		}
		if err := askJSON(ctx, q, "https://hub.docker.com/v2/search/repositories/?"+url.Values{
			"query": {name}, "page_size": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)},
		}.Encode(), nil, &d); err != nil {
			return true, err
		}
		for _, r := range d.Results {
			if !anyContains(name, r.Name, r.Description) {
				continue
			}
			kind := "r/"
			if r.Official {
				kind = "_/"
			}
			emit(CodeMatch{Repo: r.Name, URL: "https://hub.docker.com/" + kind + r.Name, Snippet: oneLine(r.Description)})
		}
		return len(d.Results) < perPage, nil
	})
}

// --- models, API collections, questions ---

// searchHuggingFace searches the text of model, dataset and space files, and
// their names.
func searchHuggingFace(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	const (
		site    = "https://huggingface.co/"
		perPage = 100
	)
	prefix := map[string]string{"model": "", "dataset": "datasets/", "space": "spaces/"}
	fullText := func() error {
		return eachPage(q, 0, min(maxPages, 10)-1, func(page int) (bool, error) {
			var d struct {
				Hits []struct {
					Name      string `json:"name"`
					Type      string `json:"type"`
					FileName  string `json:"fileName"`
					Formatted struct {
						Content []struct {
							Text string `json:"text"`
						} `json:"fileContent"`
					} `json:"formatted"`
				} `json:"hits"`
			}
			v := url.Values{"q": {q.domain}, "limit": {strconv.Itoa(perPage)}, "skip": {strconv.Itoa(page * perPage)}, "type": {"model", "dataset", "space"}}
			if err := askJSON(ctx, q, site+"api/search/full-text?"+v.Encode(), nil, &d); err != nil {
				return true, err
			}
			for _, h := range d.Hits {
				var text strings.Builder
				for _, part := range h.Formatted.Content {
					text.WriteString(part.Text)
				}
				if snippet := linesWith([]byte(text.String()), []byte(q.domain)); snippet != "" {
					emit(CodeMatch{Repo: h.Name, Path: h.FileName, Snippet: snippet,
						URL: site + prefix[h.Type] + h.Name + "/blob/main/" + (&url.URL{Path: h.FileName}).EscapedPath()})
				}
			}
			return len(d.Hits) < perPage, nil
		})
	}
	name := searchName(q.domain)
	byName := func(kind string) error {
		var found []struct {
			ID string `json:"id"`
		}
		if err := askJSON(ctx, q, site+"api/"+kind+"s?"+url.Values{"search": {name}, "limit": {strconv.Itoa(perPage * maxPages)}}.Encode(), nil, &found); err != nil {
			return err
		}
		for _, f := range found {
			if containsFold(f.ID, name) {
				emit(CodeMatch{Repo: f.ID, URL: site + prefix[kind] + f.ID})
			}
		}
		return nil
	}
	return together(fullText, func() error { return byName("model") }, func() error { return byName("dataset") }, func() error { return byName("space") })
}

// together runs fs at the same time and joins their errors.
func together(fs ...func() error) error {
	errs := make([]error, len(fs))
	var wg sync.WaitGroup
	for i, f := range fs {
		wg.Go(func() { errs[i] = f() })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// searchPostman searches public workspaces, collections and requests the way the
// site's own search page does.
func searchPostman(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	const perPage = 25 // the most it accepts
	name := searchName(q.domain)
	search := func(index string) error {
		return eachPage(q, 0, maxPages-1, func(page int) (bool, error) {
			payload, err := json.Marshal(map[string]any{
				"service": "search", "method": "POST", "path": "/search-all",
				"body": map[string]any{
					"queryIndices": []string{index}, "queryText": q.domain, "size": perPage, "from": page * perPage,
					"mergeEntities": true, "nonNestedRequests": true, "domain": "public",
				},
			})
			if err != nil {
				return true, err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.postman.com/_api/ws/proxy", bytes.NewReader(payload))
			if err != nil {
				return true, err
			}
			req.Header.Set("Content-Type", "application/json")
			body, err := q.send(req)
			if err != nil {
				return true, err
			}
			type named struct {
				Name string `json:"name"`
				Slug string `json:"slug"`
			}
			var d struct {
				Data []struct {
					Document struct {
						ID          string  `json:"id"`
						Kind        string  `json:"entityType"`
						Name        string  `json:"name"`
						Slug        string  `json:"slug"`
						Method      string  `json:"method"`
						URL         string  `json:"url"`
						Description string  `json:"description"`
						Handle      string  `json:"publisherHandle"`
						Publisher   string  `json:"publisherName"`
						Collection  named   `json:"collection"`
						Workspaces  []named `json:"workspaces"`
					} `json:"document"`
				} `json:"data"`
			}
			if err := json.Unmarshal(body, &d); err != nil {
				return true, err
			}
			for _, hit := range d.Data {
				r := hit.Document
				workspace := named{Name: r.Name, Slug: r.Slug}
				if len(r.Workspaces) > 0 {
					workspace = r.Workspaces[0]
				}
				if r.Handle == "" || !anyContains(name, r.Name, r.URL, r.Description, r.Handle, r.Publisher, r.Collection.Name, workspace.Name) {
					continue
				}
				link := "https://www.postman.com/" + r.Handle + "/" + workspace.Slug
				if r.Kind != "workspace" {
					link += "/" + r.Kind + "/" + r.ID
				}
				emit(CodeMatch{Repo: r.Handle + "/" + workspace.Slug, Path: r.Name, URL: link, Snippet: oneLine(r.Method + " " + r.URL + " " + r.Description)})
			}
			return len(d.Data) < perPage, nil
		})
	}
	return together(func() error { return search("collaboration.workspace") }, func() error { return search("runtime.collection") },
		func() error { return search("runtime.request") })
}

var htmlTag = regexp.MustCompile(`<[^>]*>`)

// searchStackOverflow searches questions and answers. The API allows 300 requests
// a day without a key.
func searchStackOverflow(ctx context.Context, q *sourceQuery, maxPages int, emit func(CodeMatch)) error {
	const perPage = 100
	for page := 1; page <= maxPages; page++ {
		var d struct {
			Items []struct {
				Title      string `json:"title"`
				Body       string `json:"body"`
				Excerpt    string `json:"excerpt"`
				QuestionID int64  `json:"question_id"`
				AnswerID   int64  `json:"answer_id"`
			} `json:"items"`
			More    bool `json:"has_more"`
			Backoff int  `json:"backoff"` // seconds
		}
		if err := askJSON(ctx, q, "https://api.stackexchange.com/2.3/search/excerpts?"+url.Values{
			"q": {`"` + q.domain + `"`}, "site": {"stackoverflow"}, "pagesize": {strconv.Itoa(perPage)}, "page": {strconv.Itoa(page)},
		}.Encode(), nil, &d); err != nil {
			return err
		}
		for _, it := range d.Items {
			text := html.UnescapeString(htmlTag.ReplaceAllString(it.Excerpt, "") + "\n" + it.Body + "\n" + it.Title)
			// The search ignores punctuation, so not every post has the text.
			snippet := linesWith([]byte(text), []byte(q.domain))
			if snippet == "" {
				continue
			}
			link := fmt.Sprintf("https://stackoverflow.com/q/%d", it.QuestionID)
			if it.AnswerID != 0 {
				link = fmt.Sprintf("https://stackoverflow.com/a/%d", it.AnswerID)
			}
			emit(CodeMatch{Repo: "stackoverflow.com", Path: html.UnescapeString(it.Title), URL: link, Snippet: snippet})
		}
		if !d.More || page == maxPages {
			break
		}
		if d.Backoff > 0 && !sleep(ctx, time.Duration(d.Backoff)*time.Second) {
			return ctx.Err()
		}
	}
	return nil
}

// --- browser extensions ---

var (
	extensionID   = regexp.MustCompile(`^[a-p]{32}$`)
	storePageData = regexp.MustCompile(`(?s)AF_initDataCallback\(\{key: 'ds:\d+', hash: '\d+', data:(.*?), sideChannel: \{\}\}\);</script>`)
)

// searchChromeWebStore reads the files of the extensions the store finds. The
// store shows one page of them.
func searchChromeWebStore(ctx context.Context, q *sourceQuery, _ int, emit func(CodeMatch)) error {
	const store = "https://chromewebstore.google.com/"
	body, err := q.get(ctx, store+"search/"+url.PathEscape(searchName(q.domain))+"?hl=en", map[string]string{"User-Agent": httpmsg.BuiltinUserAgent})
	if err != nil {
		return err
	}
	var in []archive
	seen := map[string]bool{}
	// An extension is a list that starts with its id, icon and name.
	var walk func(v any)
	walk = func(v any) {
		list, ok := v.([]any)
		if !ok {
			return
		}
		if len(list) > 6 {
			id, _ := list[0].(string)
			title, _ := list[2].(string)
			about, _ := list[6].(string)
			if extensionID.MatchString(id) && title != "" {
				if !seen[id] {
					seen[id] = true
					page := store + "detail/" + id
					in = append(in, archive{repo: title, page: page, about: about,
						url: "https://clients2.google.com/service/update2/crx?" + url.Values{
							"response": {"redirect"}, "prodversion": {"140.0"}, "acceptformat": {"crx2,crx3"}, "x": {"id=" + id + "&uc"},
						}.Encode(),
						file: func(path string) string { return page + "#" + (&url.URL{Path: path}).EscapedPath() },
					})
				}
				return
			}
		}
		for _, item := range list {
			walk(item)
		}
	}
	parsed := false
	for _, m := range storePageData.FindAllSubmatch(body, -1) {
		var data any
		if json.Unmarshal(m[1], &data) == nil {
			parsed = true
			walk(data)
		}
	}
	if !parsed {
		return errUnexpectedAnswer
	}
	return searchArchives(ctx, q, in, emit)
}
