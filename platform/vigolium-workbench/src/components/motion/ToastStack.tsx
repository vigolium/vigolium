'use client';

import { useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useToast } from '@/contexts/ToastContext';
import { useIsoLayoutEffect } from './env';
import { CheckDraw } from './CopyIcon';

const TONE = { success: 'var(--v-success)', error: 'var(--v-error)', info: 'var(--v-secondary)' } as const;
const GAP = 6;

/** Toasts pile up behind the newest one and fan out on hover or focus. */
export function ToastStack() {
  const { toasts, dismiss, hold, release } = useToast();
  const [open, setOpen] = useState(false);
  const [heights, setHeights] = useState<Record<string, number>>({});
  const list = useRef<HTMLDivElement>(null);

  useIsoLayoutEffect(() => {
    const next: Record<string, number> = {};
    list.current?.querySelectorAll<HTMLElement>('[data-toast]').forEach((el) => { next[el.dataset.toast!] = el.offsetHeight; });
    setHeights((prev) => (JSON.stringify(prev) === JSON.stringify(next) ? prev : next));
  }, [toasts]);

  if (typeof document === 'undefined') return null;
  const newestFirst = [...toasts].reverse();
  const enter = () => { setOpen(true); hold(); };
  const leave = () => { setOpen(false); release(); };
  const expanded = open && toasts.length > 0;
  const offsets: number[] = [];
  newestFirst.reduce((sum, t) => { offsets.push(sum); return sum + (heights[t.id] ?? 30) + GAP; }, 0);
  const total = newestFirst.reduce((sum, t) => sum + (heights[t.id] ?? 30) + GAP, 0);

  return createPortal(
    <div
      ref={list}
      className="v-toasts"
      style={{ height: expanded ? total : undefined }}
      onPointerEnter={enter}
      onPointerLeave={leave}
      onFocus={enter}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) leave(); }}
      role="status"
      aria-live="polite"
    >
      {newestFirst.map((t, i) => (
        <div
          key={t.id}
          data-toast={t.id}
          data-leaving={t.leaving || undefined}
          className="v-toast flex items-center gap-1.5 border px-2.5 py-1 text-xs"
          style={{
            color: TONE[t.type],
            borderColor: TONE[t.type],
            zIndex: 100 - i,
            opacity: expanded || i < 3 ? undefined : 0,
            transform: expanded
              ? `translateY(${-offsets[i]}px)`
              : `translateY(${Math.min(i, 3) * -7}px) scale(${1 - Math.min(i, 3) * 0.05})`,
          }}
        >
          {t.type === 'success' && <CheckDraw badge className="w-3.5 h-3.5" />}
          <span className="min-w-0 break-words">{t.message}</span>
          <button onClick={() => dismiss(t.id)} aria-label="Dismiss" className="v-header-btn ml-auto shrink-0">[x]</button>
        </div>
      ))}
    </div>,
    document.body,
  );
}
