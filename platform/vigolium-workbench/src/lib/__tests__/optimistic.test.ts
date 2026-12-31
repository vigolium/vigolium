import { QueryClient } from '@tanstack/react-query';
import { describe, expect, it } from 'vitest';
import { patchRow, removeRow } from '../optimistic';

const KEY = ['p1', 'findings'];
const ids = (qc: QueryClient, key: unknown[]) =>
  (qc.getQueryData(key) as { data: { id: number }[] }).data.map((r) => r.id);
const byId = (id: number) => (row: Record<string, unknown>) => row.id === id;

function seeded() {
  const qc = new QueryClient();
  qc.setQueryData([...KEY, { offset: 0 }], { data: [{ id: 1 }, { id: 2 }, { id: 3 }], total: 3 });
  qc.setQueryData(['p2', 'findings', {}], { data: [{ id: 1 }], total: 1 });
  return qc;
}

describe('removeRow', () => {
  it('drops the row from this project only and lowers the total', async () => {
    const qc = seeded();
    await removeRow(qc, KEY, byId(1));
    expect(ids(qc, [...KEY, { offset: 0 }])).toEqual([2, 3]);
    expect((qc.getQueryData([...KEY, { offset: 0 }]) as { total: number }).total).toBe(2);
    expect(ids(qc, ['p2', 'findings', {}])).toEqual([1]);
  });

  it('undoing one failed delete keeps the other rows deleted', async () => {
    const qc = seeded();
    const undoFirst = await removeRow(qc, KEY, byId(1));
    await removeRow(qc, KEY, byId(3));
    undoFirst();
    expect(ids(qc, [...KEY, { offset: 0 }])).toEqual([1, 2]);
  });

  it('does not duplicate a row a refetch already brought back', async () => {
    const qc = seeded();
    const undo = await removeRow(qc, KEY, byId(1));
    qc.setQueryData([...KEY, { offset: 0 }], { data: [{ id: 1 }, { id: 2 }, { id: 3 }], total: 3 });
    undo();
    expect(ids(qc, [...KEY, { offset: 0 }])).toEqual([1, 2, 3]);
  });
});

describe('patchRow', () => {
  it('changes list rows and single records, then restores them', async () => {
    const qc = new QueryClient();
    qc.setQueryData(['l'], { data: [{ id: 1, status: 'draft' }, { id: 2, status: 'draft' }], total: 2 });
    qc.setQueryData(['one', 1], { id: 1, status: 'draft' });
    const undoList = await patchRow(qc, ['l'], byId(1), { status: 'fixed' });
    const undoOne = await patchRow(qc, ['one', 1], byId(1), { status: 'fixed' });
    expect(qc.getQueryData(['l'])).toEqual({ data: [{ id: 1, status: 'fixed' }, { id: 2, status: 'draft' }], total: 2 });
    expect(qc.getQueryData(['one', 1])).toEqual({ id: 1, status: 'fixed' });
    undoList();
    undoOne();
    expect(qc.getQueryData(['l'])).toEqual({ data: [{ id: 1, status: 'draft' }, { id: 2, status: 'draft' }], total: 2 });
    expect(qc.getQueryData(['one', 1])).toEqual({ id: 1, status: 'draft' });
  });
});
