# Vigolium API Reference — Stats

## GET /api/stats — Scan Statistics

Returns aggregated statistics about HTTP records, modules, and findings.

```bash
curl -s http://localhost:9002/api/stats | jq .
```

```json
{
  "project_uuid": "00000000-0000-0000-defa-c01001000001",
  "http_records": {
    "total": 1234
  },
  "modules": {
    "active": { "total": 201, "enabled": 201 },
    "passive": { "total": 116, "enabled": 116 }
  },
  "findings": {
    "total": 52,
    "by_severity": {
      "critical": 2,
      "high": 10,
      "medium": 15,
      "low": 10,
      "info": 5
    }
  }
}
```

All counts are scoped to the request's project (`X-Project-UUID`).

`findings.total` counts every row of the findings table, whatever its record
kind, while `findings.by_severity` counts findings only (`record_kind:
finding`). Candidates (unproven leads) and observations (informational facts)
are therefore in `total` but not in `by_severity`, so `total` can exceed the
sum of `by_severity`. For a count by record kind, use the CLI's `scan -j`
document or `finding --record-kind`.
