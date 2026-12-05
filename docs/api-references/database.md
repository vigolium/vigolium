# Vigolium API Reference — Generic Database API

Unified CRUD API for interacting with any database table. Returns raw JSON and supports pagination, filtering, sorting, column selection, and full-text search across all tables.

Read endpoints (GET) require **viewer** role or above. Write endpoints (POST, PUT, DELETE) require **admin** role.

### Project scoping

A table is project-scoped when it has a `project_uuid` column. The server
decides this by introspecting the table's columns on every request, so new
tables are scoped automatically; there is no hand-kept list.

- **List** (`GET .../records`) on a project-scoped table adds
  `project_uuid = <X-Project-UUID>` (the default project when the header is
  absent). `?all_projects=true` lifts the filter and requires the **admin**
  role; a viewer gets `403`.
- **Get one** (`GET .../records/:id`) on a project-scoped table returns `404`
  for a record that belongs to another project, never `403`, so cross-project
  existence does not leak.
- A table **without** `project_uuid` (`users`, `projects`, `finding_records`,
  ...) is admin-only for both list and get; other roles get `403`.
- **Create** injects the request's project into `project_uuid` when the body
  omits it.
- **Update** and **delete** (admin-only) on a project-scoped table only touch
  a record of the request's project: a record of another project is `404`,
  as on get, and nothing is changed. An update cannot change `project_uuid`
  to move a record into another project (`400`).
- **List tables** (`GET /api/db/tables`) counts the request project's rows in
  each project-scoped table (`project_scoped: true`). `?all_projects=true`
  (admin only; a viewer gets `403`) counts every project's rows. Tables without
  `project_uuid` are listed, with their whole-store count, for admins only.

### Secret columns

Rows read through this API (list and get) have the OAST session key material
in `oast_sessions` (`secret_key`, `private_key`, `public_key`, `token`)
replaced with `"<redacted>"` when set. The same columns are cleared when a
session closes and in exported SQLite copies.

A redacted column cannot be queried either: a `filter.<column>` (any operator)
or `sort` naming one is refused with `400`, and `search` never matches against
one. Matching or ordering on a secret would otherwise reveal it one character
at a time.

### Response shape

The bodies below are the version 1 shapes. With API version 2 (see
[Response Versions](overview.md#response-versions)) the list endpoints return
the shared list envelope instead.

---

## GET /api/db/tables — List All Tables

Returns the database tables with their row counts, scoped to the request's
project (see [Project scoping](#project-scoping)).

```bash
curl -s http://localhost:9002/api/db/tables \
  -H "X-Project-UUID: $PROJECT" | jq .

# Every project's rows (admin only)
curl -s 'http://localhost:9002/api/db/tables?all_projects=true' | jq .
```

```json
{
  "tables": [
    { "name": "agentic_scans", "row_count": 42, "project_scoped": true },
    { "name": "findings", "row_count": 1567, "project_scoped": true },
    { "name": "http_records", "row_count": 24301, "project_scoped": true },
    { "name": "scans", "row_count": 15, "project_scoped": true },
    { "name": "users", "row_count": 2 }
  ],
  "total": 12
}
```

`project_scoped` is `true` when `row_count` counts the request project's rows
only; it is absent for a table without `project_uuid` (admins only) and for
every table under `all_projects=true`. A `row_count` of `-1` means the count
failed.

| Code | Condition |
|------|-----------|
| 403  | `all_projects=true` without the admin role |

---

## GET /api/db/tables/:table/columns — List Table Columns

Returns column metadata and primary key information for a specific table.

```bash
# Get columns for the findings table
curl -s http://localhost:9002/api/db/tables/findings/columns | jq .
```

```json
{
  "table": "findings",
  "columns": [
    { "name": "id", "type": "INTEGER", "nullable": "no" },
    { "name": "project_uuid", "type": "TEXT", "nullable": "no" },
    { "name": "module_id", "type": "TEXT", "nullable": "yes" },
    { "name": "severity", "type": "TEXT", "nullable": "yes" },
    { "name": "created_at", "type": "DATETIME", "nullable": "no" }
  ],
  "primary_key": ["id"],
  "total": 22
}
```

**Error responses:**

| Code | Condition                        |
|------|----------------------------------|
| 404  | Table name not found in database |

---

## GET /api/db/tables/:table/records — List Records

Returns paginated, filtered, sorted records from any table.

**Query parameters:**

| Parameter              | Type   | Default | Description                                                    |
|------------------------|--------|---------|----------------------------------------------------------------|
| `limit`                | int    | 100     | Number of records to return (max 1000)                         |
| `offset`               | int    | 0       | Offset for pagination                                          |
| `sort`                 | string |         | Column name to sort by (validated against table schema)        |
| `order`                | string | `desc`  | Sort order: `asc` or `desc`                                   |
| `columns`              | string |         | Comma-separated column whitelist (only return these columns)   |
| `search`               | string |         | Fuzzy search across all text/varchar columns                   |
| `truncate`             | int    | 0       | Truncate large text/binary fields to N characters (0 = full)   |
| `all_projects`         | string | `false` | Set to `true` to disable automatic project_uuid filtering      |
| `filter.<column>`      | string |         | Exact match filter on a column                                 |
| `filter.<column>__like`| string |         | SQL LIKE pattern match (`%` wildcards)                         |
| `filter.<column>__gt`  | string |         | Greater than comparison                                        |
| `filter.<column>__gte` | string |         | Greater than or equal comparison                                |
| `filter.<column>__lt`  | string |         | Less than comparison                                           |
| `filter.<column>__lte` | string |         | Less than or equal comparison                                  |
| `filter.<column>__in`  | string |         | Comma-separated IN list                                        |
| `filter.<column>__neq` | string |         | Not equal comparison                                           |

```bash
# List HTTP records with default pagination
curl -s http://localhost:9002/api/db/tables/http_records/records | jq .

# Filter findings by severity
curl -s 'http://localhost:9002/api/db/tables/findings/records?filter.severity__in=critical,high' | jq .

# Search across text fields
curl -s 'http://localhost:9002/api/db/tables/http_records/records?search=example.com' | jq .

# Select specific columns only
curl -s 'http://localhost:9002/api/db/tables/http_records/records?columns=uuid,hostname,method,path,status_code' | jq .

# Sort by response time, ascending
curl -s 'http://localhost:9002/api/db/tables/http_records/records?sort=response_time_ms&order=asc' | jq .

# Combine filters: GET requests with status > 399
curl -s 'http://localhost:9002/api/db/tables/http_records/records?filter.method=GET&filter.status_code__gt=399' | jq .

# LIKE filter with wildcards
curl -s 'http://localhost:9002/api/db/tables/http_records/records?filter.hostname__like=%25example%25' | jq .

# Paginate through results
curl -s 'http://localhost:9002/api/db/tables/http_records/records?limit=50&offset=100' | jq .

# Truncate large fields for listing views
curl -s 'http://localhost:9002/api/db/tables/http_records/records?truncate=200' | jq .

# List all agent runs across all projects
curl -s 'http://localhost:9002/api/db/tables/agentic_scans/records?all_projects=true' | jq .

# List scan logs for a specific scan
curl -s 'http://localhost:9002/api/db/tables/scan_logs/records?filter.scan_uuid=abc-123&sort=created_at&order=asc' | jq .
```

```json
{
  "table": "http_records",
  "total": 4521,
  "limit": 100,
  "offset": 0,
  "columns": ["uuid", "hostname", "method", "path", "status_code", "..."],
  "records": [
    {
      "uuid": "rec-0001-aaaa-bbbb-cccc",
      "hostname": "example.com",
      "method": "GET",
      "path": "/api/users",
      "status_code": 200
    }
  ]
}
```

**Error responses:**

| Code | Condition                              |
|------|----------------------------------------|
| 400  | Non-integer `limit`, `offset` or `truncate`; unknown filter column or unsupported filter operator; a filter or `sort` on a redacted column |
| 403  | `all_projects=true` without the admin role, or a table without `project_uuid` and a non-admin caller |
| 404  | Table not found                        |

Unknown `sort` and `columns` names are ignored rather than rejected (a `sort`
on a redacted column is refused, see [Secret columns](#secret-columns)).

---

## GET /api/db/tables/:table/records/:id — Get Single Record

Returns a single record by its primary key value. Only works for tables with a single-column primary key. A record from another project is reported as not found.

```bash
# Get a specific HTTP record by UUID
curl -s http://localhost:9002/api/db/tables/http_records/records/rec-0001-aaaa-bbbb-cccc | jq .

# Get a specific finding by ID
curl -s http://localhost:9002/api/db/tables/findings/records/42 | jq .
```

```json
{
  "table": "findings",
  "record": {
    "id": 42,
    "project_uuid": "00000000-0000-0000-defa-c01001000001",
    "module_id": "xss-light-url-params",
    "module_name": "Reflected XSS",
    "severity": "high",
    "confidence": "certain",
    "matched_at": "https://example.com/search?q=test",
    "created_at": "2026-03-20T14:30:00Z"
  }
}
```

**Error responses:**

| Code | Condition                                              |
|------|--------------------------------------------------------|
| 400  | Composite PK (not supported)                           |
| 403  | Table has no `project_uuid` and the caller is not admin |
| 404  | Table not found, record not found, or record in another project |

---

## POST /api/db/tables/:table/records — Create Record

Inserts a new record into the specified table. Requires **admin** role.

The request body is a JSON object where keys are column names and values are the data to insert. Column names are validated against the table schema. For project-scoped tables, `project_uuid` is automatically injected from the `X-Project-UUID` header if not provided in the body.

```bash
# Create a scope rule
curl -s -X POST http://localhost:9002/api/db/tables/scopes/records \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "include-example",
    "rule_type": "include",
    "host_pattern": "*.example.com",
    "enabled": true
  }' | jq .
```

Returns `201 Created`:

```json
{
  "table": "scopes",
  "message": "record created"
}
```

**Error responses:**

| Code | Condition                                    |
|------|----------------------------------------------|
| 400  | Invalid JSON, invalid column name, or empty fields |
| 404  | Table not found                              |
| 500  | Database constraint violation                |

---

## PUT /api/db/tables/:table/records/:id — Update Record

Updates one or more fields on an existing record. Requires **admin** role.

Only the fields included in the request body are updated (partial update). Primary key columns cannot be updated. Column names are validated against the table schema. On a project-scoped table the record must belong to the request's project, and `project_uuid` cannot be changed to another project.

```bash
# Update a finding's severity
curl -s -X PUT http://localhost:9002/api/db/tables/findings/records/42 \
  -H 'Content-Type: application/json' \
  -d '{"severity": "critical"}' | jq .

# Update an HTTP record's risk score and remarks
curl -s -X PUT http://localhost:9002/api/db/tables/http_records/records/rec-0001-aaaa-bbbb-cccc \
  -H 'Content-Type: application/json' \
  -d '{"risk_score": 85, "remarks": "manually verified"}' | jq .
```

```json
{
  "table": "findings",
  "id": "42",
  "message": "record updated"
}
```

**Error responses:**

| Code | Condition                                           |
|------|-----------------------------------------------------|
| 400  | Invalid JSON, invalid column, empty body, attempt to update the PK, composite PK (not supported), or a `project_uuid` other than the request's project |
| 404  | Table not found, record not found, or record in another project |
| 500  | Database error                                      |

---

## DELETE /api/db/tables/:table/records/:id — Delete Record

Deletes a single record by primary key. Requires **admin** role. On a project-scoped table the record must belong to the request's project.

```bash
# Delete a finding
curl -s -X DELETE http://localhost:9002/api/db/tables/findings/records/42 | jq .

# Delete a scan log entry
curl -s -X DELETE http://localhost:9002/api/db/tables/scan_logs/records/100 | jq .
```

```json
{
  "table": "findings",
  "id": "42",
  "message": "record deleted"
}
```

**Error responses:**

| Code | Condition          |
|------|--------------------|
| 400  | Composite PK (not supported) |
| 404  | Table not found, record not found, or record in another project |
| 500  | Database error     |
