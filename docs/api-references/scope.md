# Vigolium API Reference — Scope

The scope endpoints read and write the **global** scope: the `scope` section of
the server's config file. They do not read or change a project's overlay
(`~/.vigolium/projects/<uuid>/config.yaml`). A REST scan or ingest in a project
starts from the global scope with that project's overlay applied on top, so
when a project overlays a rule, `GET /api/scope` does not show what its scans
use. Edit a project's overlay with `vigolium scope set --project <uuid> <rule>
<value>`.

## GET /api/scope — View Scope Config

Returns the global scope configuration. Any authenticated role may read it.

```bash
curl -s http://localhost:9002/api/scope | jq .
```

```json
{
  "applied_on_ingest": false,
  "cli_origin_mode": "balanced",
  "host": { "Include": ["*"], "Exclude": [] },
  "path": { "Include": ["*"], "Exclude": [] },
  "status_code": { "Include": ["*"], "Exclude": [] },
  "request_content_type": { "Include": ["*"], "Exclude": [] },
  "response_content_type": { "Include": ["*"], "Exclude": [] },
  "request_string": { "Include": [], "Exclude": [] },
  "response_string": { "Include": [], "Exclude": [] },
  "cidr": { "Include": [], "Exclude": [] },
  "port": { "Include": [], "Exclude": [] },
  "max_request_body_size": 1048576,
  "max_response_body_size": 524288000,
  "body_size_exceeded_action": "truncate",
  "ignore_static_file": true,
  "ignore_static_content_type": {
    "images": [".jpg", ".jpeg", ".png", ".gif"],
    "fonts": [".ttf", ".otf", ".woff", ".woff2"]
  }
}
```

Rule lists serialize with capitalised keys (`Include` / `Exclude`). Request
bodies accept either `include`/`exclude` or `Include`/`Exclude`. `methods`
appears only when an HTTP method allow-list is set. The
`ignore_static_content_type` object contains the complete configured extension
catalog; the response above abbreviates two categories.

---

## POST /api/scope — Update Scope Config

Partially updates the seven include/exclude rules (`host`, `path`,
`status_code`, `request_content_type`, `response_content_type`,
`request_string`, `response_string`) of the global scope and, when explicitly
present, `applied_on_ingest`. Requires the admin role. A rule whose `include`
or `exclude` list is set in the body is replaced; everything else keeps its
value. The config file is edited in place, keeping its comments and `${VAR}`
placeholders, and the server's cached scope matcher is reset so the next scan
or ingest sees the change. The body is not validated beyond JSON parsing. Use
`POST /api/config` for `cli_origin_mode`, body-size limits and static-file
settings.

**Scope rules:**

Each scope rule has `include` and `exclude` lists. Exclude takes priority over include. Patterns support `*` wildcards.

```bash
# Exclude internal hosts
curl -s -X POST http://localhost:9002/api/scope \
  -H "Content-Type: application/json" \
  -d '{
    "host": {
      "exclude": ["*.internal.com", "localhost"]
    }
  }' | jq .

# Exclude specific status codes
curl -s -X POST http://localhost:9002/api/scope \
  -H "Content-Type: application/json" \
  -d '{
    "status_code": {
      "exclude": ["404", "500"]
    }
  }' | jq .

# Restrict scanning to specific hosts
curl -s -X POST http://localhost:9002/api/scope \
  -H "Content-Type: application/json" \
  -d '{
    "host": {
      "include": ["*.example.com", "api.target.io"],
      "exclude": ["cdn.example.com"]
    }
  }' | jq .

# Reject out-of-scope traffic during ingestion instead of only skipping it at scan time
curl -s -X POST http://localhost:9002/api/scope \
  -H "Content-Type: application/json" \
  -d '{"applied_on_ingest": true}' | jq .

```

**Response:**

```json
{
  "message": "Scope updated successfully",
  "scope": {
    "applied_on_ingest": false,
    "cli_origin_mode": "balanced",
    "host": { "Include": ["*"], "Exclude": ["*.internal.com", "localhost"] },
    "path": { "Include": ["*"], "Exclude": [] },
    "status_code": { "Include": ["*"], "Exclude": [] },
    "request_content_type": { "Include": ["*"], "Exclude": [] },
    "response_content_type": { "Include": ["*"], "Exclude": [] },
    "request_string": { "Include": [], "Exclude": [] },
    "response_string": { "Include": [], "Exclude": [] },
    "cidr": { "Include": [], "Exclude": [] },
    "port": { "Include": [], "Exclude": [] },
    "max_request_body_size": 1048576,
    "max_response_body_size": 524288000,
    "body_size_exceeded_action": "truncate",
    "ignore_static_file": true,
    "ignore_static_content_type": {}
  }
}
```

`scope` is the global scope after the write. The response returns the full
static-extension catalog even though the example uses an empty object for
brevity. Errors: `400` for a body that is not valid JSON, `500` when the
settings are unavailable or the config file could not be written.

The CLI equivalent is `vigolium scope set <rule> <value>` (global config); add
`--project <uuid>` to edit a project's overlay, which this endpoint cannot do.
