import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useHttpRecords } from '@/api/hooks';
import type { HttpRecordsQueryParams } from '@/api/types';
import { TYPING_DEBOUNCE_MS, useTypingDebounce } from '../useTypingDebounce';

const KEYS = ['search', 'hostname'] as const;

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function setup(initial: HttpRecordsQueryParams) {
  const view = renderHook(({ params }) => useTypingDebounce(params, KEYS), {
    initialProps: { params: initial },
  });
  return {
    set: (params: HttpRecordsQueryParams) => view.rerender({ params }),
    applied: () => view.result.current[0],
    applyNow: () => act(() => view.result.current[1]()),
    wait: (ms: number) => act(() => vi.advanceTimersByTime(ms)),
    unmount: view.unmount,
  };
}

describe('useTypingDebounce', () => {
  it('applies only the last text, once typing stops', () => {
    const h = setup({ offset: 0 });
    for (const search of ['a', 'ad', 'adm']) {
      h.set({ offset: 0, search });
      h.wait(TYPING_DEBOUNCE_MS - 1);
      expect(h.applied().search).toBeUndefined();
    }
    h.wait(1);
    expect(h.applied()).toEqual({ offset: 0, search: 'adm' });
  });

  it('holds the page reset together with the text that caused it', () => {
    const h = setup({ offset: 200, search: 'a' });
    h.set({ offset: 0, search: 'ab' });
    expect(h.applied()).toEqual({ offset: 200, search: 'a' });
    h.wait(TYPING_DEBOUNCE_MS);
    expect(h.applied()).toEqual({ offset: 0, search: 'ab' });
  });

  it('applies at once on Enter, on clear, and when the text returns to what is applied', () => {
    const h = setup({ offset: 0 });
    h.set({ offset: 0, search: 'a' });
    h.applyNow();
    expect(h.applied().search).toBe('a');

    h.set({ offset: 0, search: 'ab' });
    h.set({ offset: 100, search: 'a' });
    expect(h.applied()).toEqual({ offset: 100, search: 'a' });

    h.set({ offset: 0, search: 'ab' });
    h.set({ offset: 0, search: undefined });
    expect(h.applied()).toEqual({ offset: 0, search: undefined });
    h.wait(TYPING_DEBOUNCE_MS * 2);
    expect(h.applied()).toEqual({ offset: 0, search: undefined });
  });

  it('does not delay paging or dropdown filters', () => {
    const h = setup({ offset: 0, search: 'a' });
    h.set({ offset: 100, search: 'a', method: 'POST' });
    expect(h.applied()).toEqual({ offset: 100, search: 'a', method: 'POST' });
  });

  it('leaves no timer behind after unmount', () => {
    const h = setup({ offset: 0 });
    h.set({ offset: 0, search: 'a' });
    h.unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe('record search while typing', () => {
  it('sends one request per pause, aborts the superseded one and shows the newest answer', async () => {
    const calls: { search: string | null; signal: AbortSignal; answer: () => void }[] = [];
    vi.stubGlobal('fetch', (url: string, init: RequestInit) =>
      new Promise((resolve, reject) => {
        const search = new URL(url).searchParams.get('search');
        const signal = init.signal as AbortSignal;
        signal.addEventListener('abort', () => reject(signal.reason));
        calls.push({ search, signal, answer: () => resolve(Response.json({ data: [], query: search })) });
      }),
    );
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
    const view = renderHook(
      ({ params }: { params: HttpRecordsQueryParams }) => useHttpRecords(useTypingDebounce(params, KEYS)[0]),
      { wrapper, initialProps: { params: {} } },
    );
    const type = async (texts: string[]) => {
      for (const search of texts) {
        view.rerender({ params: { search } });
        await act(() => vi.advanceTimersByTimeAsync(100));
      }
      await act(() => vi.advanceTimersByTimeAsync(TYPING_DEBOUNCE_MS));
    };

    await type(['a', 'ad', 'adm']);
    await type(['admi', 'admin']);
    expect(calls.map((c) => c.search)).toEqual([null, 'adm', 'admin']);
    expect(calls.map((c) => c.signal.aborted)).toEqual([true, true, false]);

    calls[2].answer();
    await act(() => vi.advanceTimersByTimeAsync(0));
    calls[1].answer();
    await act(() => vi.advanceTimersByTimeAsync(0));
    expect(view.result.current.data).toMatchObject({ query: 'admin' });
    expect(view.result.current.error).toBeNull();
    client.clear();
  });
});
