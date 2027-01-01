import type { QueryClient, QueryKey } from '@tanstack/react-query';

type Row = Record<string, unknown>;
type Page = Row & { total?: number };

/** The id the database API uses for a row: its primary key, or the usual columns when that is composite. */
export function primaryKeyValue(row: Row, primaryKey: string[]): string {
  const columns = primaryKey.length === 1 ? primaryKey : ['id', 'uuid', 'name'];
  const column = columns.find((c) => row[c] !== undefined);
  return column ? String(row[column] ?? '') : '';
}

/** Rows live in a bare array, or under `data` / `records` on a page body. */
function rowsOf(cached: unknown): { field: 'data' | 'records' | null; rows: Row[] } | null {
  if (Array.isArray(cached)) return { field: null, rows: cached };
  const page = cached as Page | undefined;
  if (Array.isArray(page?.data)) return { field: 'data', rows: page.data };
  if (Array.isArray(page?.records)) return { field: 'records', rows: page.records };
  return null;
}

function withRows(cached: unknown, field: 'data' | 'records' | null, rows: Row[], delta: number): unknown {
  if (field === null) return rows;
  const page = cached as Page;
  return {
    ...page,
    [field]: rows,
    ...(typeof page.total === 'number' ? { total: Math.max(0, page.total + delta) } : {}),
  };
}

/**
 * Drops the matching row from every cached list under `prefix`. The returned
 * undo puts back only that row, so one failure in a bulk delete does not bring
 * back the rows whose delete succeeded.
 */
export async function removeRow(
  qc: QueryClient, prefix: QueryKey, matches: (row: Row) => boolean,
): Promise<() => void> {
  await qc.cancelQueries({ queryKey: prefix });
  const taken: { key: QueryKey; index: number; row: Row }[] = [];
  for (const [key, cached] of qc.getQueriesData({ queryKey: prefix })) {
    const list = rowsOf(cached);
    const index = list ? list.rows.findIndex(matches) : -1;
    if (!list || index < 0) continue;
    taken.push({ key, index, row: list.rows[index] });
    qc.setQueryData(key, withRows(cached, list.field, list.rows.filter((_, i) => i !== index), -1));
  }
  return () => {
    for (const { key, index, row } of taken) {
      const cached = qc.getQueryData(key);
      const list = rowsOf(cached);
      if (!list || list.rows.some(matches)) continue;
      const rows = [...list.rows];
      rows.splice(Math.min(index, rows.length), 0, row);
      qc.setQueryData(key, withRows(cached, list.field, rows, 1));
    }
  };
}

/** Merges `patch` into the matching row everywhere it is cached, with an undo. */
export async function patchRow(
  qc: QueryClient, prefix: QueryKey, matches: (row: Row) => boolean, patch: Row,
): Promise<() => void> {
  await qc.cancelQueries({ queryKey: prefix });
  const swap = (key: QueryKey, change: (row: Row) => Row) => {
    const cached = qc.getQueryData(key);
    const list = rowsOf(cached);
    if (list) qc.setQueryData(key, withRows(cached, list.field, list.rows.map((r) => (matches(r) ? change(r) : r)), 0));
    else if (cached && matches(cached as Row)) qc.setQueryData(key, change(cached as Row));
  };
  const old: { key: QueryKey; values: Row }[] = [];
  for (const [key, cached] of qc.getQueriesData({ queryKey: prefix })) {
    const row = (rowsOf(cached)?.rows ?? (cached ? [cached as Row] : [])).find(matches);
    if (!row) continue;
    old.push({ key, values: Object.fromEntries(Object.keys(patch).map((k) => [k, row[k]])) });
    swap(key, (r) => ({ ...r, ...patch }));
  }
  return () => { for (const { key, values } of old) swap(key, (r) => ({ ...r, ...values })); };
}
