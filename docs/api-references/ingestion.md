# Vigolium API Reference — Ingestion

## POST /api/ingest-http — Ingest HTTP Data

Import HTTP request/response data into the database for scanning. Supports multiple input formats.

**Headers:**

| Header            | Required | Description                                                        |
|-------------------|----------|--------------------------------------------------------------------|
| `Content-Type`    | Yes      | Must be `application/json`                                         |
| `X-Project-UUID`  | No       | Project UUID to scope the imported data. Falls back to the default project if omitted. |

**Request body:**

| Field                  | Type   | Required | Description                              |
|------------------------|--------|----------|------------------------------------------|
| `input_mode`           | string | Yes      | Input format (see modes below)           |
| `url`                  | string | No       | Base URL for `openapi`, endpoint for `wsdl`, `{{baseUrl}}` for `postman`; overrides the host of each record for the other modes |
| `content`              | string | No       | Raw content (plaintext)                  |
| `content_base64`       | string | No       | Base64-encoded content                   |
| `http_request_base64`  | string | No       | Base64-encoded raw HTTP request (for `burp_base64`) |
| `http_response_base64` | string | No       | Base64-encoded raw HTTP response (for `burp_base64`) |
| `variables`            | object | No       | Values for Postman `{{name}}` placeholders and OpenAPI/WSDL parameters and credentials (the REST form of `--spec-var`), e.g. `{"baseUrl": "https://api.example.com", "bearer": "<token>"}` |
| `fetch_responses`      | bool   | No       | Send each record that arrives without a response to its target and store the answer (the REST form of `vigolium ingest --fetch-responses`). Default `false`: nothing is sent. See [Fetching responses](#fetching-responses) |

**Input modes:**

`input_mode` takes the same format names and aliases as the CLI's `-I`, plus three REST-only single-item modes and `auto`. An unknown mode returns 400 (`unsupported_input_mode`) with every accepted value in `details`.

| Mode                  | Description                          | Content field  |
|-----------------------|--------------------------------------|----------------|
| `auto`                | Detect the format from the content (same detector as `-i` without `-I`); the response's `detected_format` names it. Undetectable content returns 400 (`input_unparsed`) | `content`      |
| `url`                 | Single URL                           | `content`      |
| `curl`                | Single curl command                  | `content`      |
| `burp_base64`         | Base64 raw HTTP request (+response)  | `http_request_base64` |
| `urls` / `url_file` / `url` list aliases | Newline-separated list of URLs; `#` comments skipped. Content that is mostly not URLs returns 400 (`input_unparsed`) naming the format it resembles | `content`      |
| `openapi` / `swagger` | OpenAPI/Swagger spec (JSON or YAML)  | `content`      |
| `postman` / `postman_collection` | Postman Collection v2      | `content`      |
| `har` / `http_archive`| HAR (HTTP Archive) 1.2 JSON          | `content`      |
| `wsdl` / `soap`       | WSDL 1.1 service description (`url` = endpoint) | `content` |
| `burpxml` / `burp`    | Burp "Save items" XML export         | `content`      |
| `burpraw` / `raw`     | Raw HTTP request, optionally `***` + response | `content` |
| `burpscope`           | Burp scope / project config (include rules → URLs) | `content` |
| `nuclei`              | Nuclei JSONL output                  | `content`      |
| `deparos`             | Deparos discovery JSONL              | `content`      |

### Fetching responses

By default the endpoint sends **nothing** to any target. A record that arrives
with a response (HAR, Burp XML, `burp_base64` with `http_response_base64`, a
raw request followed by `***` and its response) is stored as captured; a record
without one (a URL, a URL list line, a curl command, a spec operation) is stored
as a request-only template. A later scan sends its GET/HEAD/OPTIONS templates,
and its write templates only with `allow_writes`.

Set `"fetch_responses": true` to send each request-only record and store the
live answer, as `vigolium ingest --fetch-responses` does on the CLI:

- Every record is checked against the **project's scope** (the global scope
  with the project's overlay applied, see [Scope](scope.md)) **before** it is
  sent: a host or path outside it, or a static asset, is never contacted.
  The record is still stored request-only unless `scope.applied_on_ingest`
  refuses it.
- Write methods are sent too, as on the CLI: with `fetch_responses` a `POST`,
  `PUT`, `PATCH` or `DELETE` record is performed against the target. Leave the
  field off for specs and captures whose write operations must not run.
- In a multi-host capture ingested without `url`, only records for the primary
  host (`derived_scope`) are sent; the others are stored as context.
- A server started with `--disable-fetch-response` sends nothing whatever the
  request says.

The response's `fetched` counts the records that were sent and stored with the
live answer.

### Ingest a URL

```bash
curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -d '{
    "input_mode": "url",
    "content": "https://example.com/api/users?id=1"
  }' | jq .
```

### Ingest a curl command

```bash
curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -d '{
    "input_mode": "curl",
    "content": "curl -X POST https://example.com/login -d \"user=admin&pass=test\""
  }' | jq .
```

### Ingest a list of URLs

```bash
curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -d '{
    "input_mode": "url_file",
    "content": "https://example.com/page1\nhttps://example.com/page2\nhttps://example.com/page3"
  }' | jq .
```

### Ingest a raw HTTP request (base64)

```bash
# Base64-encode a raw HTTP request
REQ_B64=$(printf 'GET /api/users HTTP/1.1\r\nHost: example.com\r\n\r\n' | base64)

curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -d "{
    \"input_mode\": \"burp_base64\",
    \"http_request_base64\": \"$REQ_B64\"
  }" | jq .
```

### Ingest a raw HTTP request with a URL hint (base64)

Raw HTTP requests don't contain the scheme (`https` vs `http`) and the `Host` header alone may not reflect the actual target (e.g. behind a reverse proxy). Provide `url` alongside `http_request_base64` so the parser can resolve the correct scheme and hostname.

```bash
REQ_B64=$(printf 'POST /api/login HTTP/1.1\r\nHost: internal-lb\r\nContent-Type: application/json\r\n\r\n{"user":"admin"}' | base64)

curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -d "{
    \"input_mode\": \"burp_base64\",
    \"url\": \"https://app.example.com\",
    \"http_request_base64\": \"$REQ_B64\"
  }" | jq .
```

The `url` field provides the scheme (`https`) and the public hostname (`app.example.com`), overriding whatever `Host` header appeared in the raw request.

### Ingest a HAR file

```bash
curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -d "{
    \"input_mode\": \"har\",
    \"content_base64\": \"$(base64 < recording.har)\"
  }" | jq .
```

### Ingest an OpenAPI spec

```bash
curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -d "{
    \"input_mode\": \"openapi\",
    \"content_base64\": \"$(base64 < openapi.json)\"
  }" | jq .
```

**Response:**

```json
{
  "project_uuid": "00000000-0000-0000-defa-c01001000001",
  "imported": 15,
  "skipped": 1,
  "format": "openapi",
  "skipped_reasons": {"out_of_scope": 1, "skipped_operation": 2},
  "errors": [],
  "message": "imported 15 requests from OpenAPI spec (1 filtered by scope) (2 operations produced no request)"
}
```

`skipped` is the number of records filtered by scope. `fetched` (present only
when `fetch_responses` sent something) is the number of records stored with a
live answer. `derived_scope` names the primary host a multi-host capture was
scoped to and `context_only` counts the records of other hosts stored as
context (source `ingest-context`, never fetched or scanned on receive). `skipped_reasons` counts everything that did not become a record, by reason: `out_of_scope`, `unparsed_line` (URL lists), `skipped_operation` (OpenAPI), `skipped_request` (Postman requests that could not be built, typically an unresolved `{{variable}}` in the URL; each such variable is named in `errors`). `format` is the parser used and `detected_format` is set for `auto`.

OpenAPI security schemes take their credential from `variables`: `bearer` (or the scheme name, or `Authorization`) for `http bearer`, `oauth2` and `openIdConnect`; `basic` as `user:pass` for `http basic`; the parameter name for `apiKey`. A value already starting with `Bearer `/`Basic ` is used as-is.

### Detect the format

```bash
curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -d "{
    \"input_mode\": \"auto\",
    \"content_base64\": \"$(base64 < export.json)\"
  }" | jq '.detected_format, .imported'
```

### Ingest into a specific project

Use the `X-Project-UUID` header to scope imported data to a project. If omitted, data is stored under the default project.

```bash
curl -s -X POST http://localhost:9002/api/ingest-http \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "input_mode": "url",
    "content": "https://example.com/api/users"
  }' | jq .
```

```json
{
  "project_uuid": "my-project-uuid",
  "imported": 1,
  "skipped": 0,
  "message": "imported 1 request from URL"
}
```

---

## POST /api/import — Import Scan Data

Imports scan data into the request's project. The `Content-Type` selects the input:

| Content-Type | Body |
|---|---|
| `multipart/form-data` | `file`: a `.jsonl`/`.ndjson` export, or a `.tar.gz`/`.tgz`/`.zip` archive of audit output or JSONL files |
| `application/json` | `url`: a `gs://` (or `gcs://`) address of such a file; needs [cloud storage](../storage.md) enabled |

Both accept an optional `agentic_scan_uuid` (form or body field) that attaches the
findings to an existing agentic scan instead of creating one.

```bash
curl -s -X POST http://localhost:9002/api/import \
  -H "X-Project-UUID: my-project-uuid" \
  -F "file=@scan-export.jsonl" | jq .

curl -s -X POST http://localhost:9002/api/import \
  -H "Content-Type: application/json" \
  -d '{"url": "gs://my-project-uuid/imports/results.tar.gz"}' | jq .
```

```json
{
  "created_new": false,
  "records_imported": 120,
  "findings_total": 8,
  "findings_saved": 7,
  "findings_skipped": 1
}
```

`agentic_scan_uuid`, `parse_errors`, `severity`, `session_dir` and `storage_url`
appear when they apply.

| Code | Condition |
|---|---|
| 400 | Missing `file` or `url`, a non-`gs://` URL, or a file that cannot be imported |
| 415 | Any other `Content-Type` |
| 503 | Database unavailable, or cloud storage not enabled for a `url` import |

---

## POST /api/burp/sitemap/snapshot — Ingest a Burp Site Map

Upserts one chunk (at most 200 records) of a Burp Site map, stored with
`source=burp-sitemap`. The Burp extension calls it.

| Field | Type | Description |
|---|---|---|
| `snapshot_id` | string | Identifier shared by the chunks of one snapshot |
| `chunk_index` | int | Position of this chunk |
| `final_chunk` | bool | True on the last chunk |
| `captured_at` | string | Optional capture time |
| `records[].url` | string | Request URL |
| `records[].request_base64` | string | Raw request, base64 |
| `records[].response_base64` | string | Raw response, base64 (optional) |

```json
{ "received": 200, "inserted": 150, "updated": 10, "unchanged": 39, "skipped": 1, "errors": ["invalid snapshot request encoding"] }
```

A record that cannot be parsed is counted in `skipped`; the rest are stored. A
chunk of more than 200 records gets `400`.
