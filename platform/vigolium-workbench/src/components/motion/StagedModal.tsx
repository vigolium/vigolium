'use client';

import { useEffect, useRef, type CSSProperties, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { usePresence } from './Pop';

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])';

/** A dialog that dims, blurs and pushes back the page behind it. */
export function StagedModal({ open, onClose, label, className = '', style, children }: {
  open: boolean; onClose: () => void; label: string; className?: string; style?: CSSProperties; children: ReactNode;
}) {
  const { mounted, closing } = usePresence(open, 180);
  const panel = useRef<HTMLDivElement>(null);
  const close = useRef(onClose);
  useEffect(() => { close.current = onClose; });

  useEffect(() => {
    if (!open) return;
    const html = document.documentElement;
    const returnTo = document.activeElement as HTMLElement | null;
    html.style.setProperty('--stage-y', `${window.scrollY + window.innerHeight / 2}px`);
    html.dataset.staged = 'true';
    (panel.current?.querySelector<HTMLElement>('input') ?? panel.current)?.focus();

    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { e.stopPropagation(); close.current(); return; }
      if (e.key !== 'Tab' || !panel.current) return;
      const items = [...panel.current.querySelectorAll<HTMLElement>(FOCUSABLE)];
      const edge = e.shiftKey ? items[0] : items[items.length - 1];
      if (items.length && document.activeElement === edge) {
        e.preventDefault();
        (e.shiftKey ? items[items.length - 1] : items[0]).focus();
      }
    };
    document.addEventListener('keydown', onKey, true);
    return () => {
      document.removeEventListener('keydown', onKey, true);
      delete html.dataset.staged;
      returnTo?.focus?.();
    };
  }, [open]);

  if (!mounted) return null;
  return createPortal(
    <div className="v-modal fixed inset-0 z-50 flex items-center justify-center" data-closing={closing || undefined} inert={closing}>
      <div ref={panel} role="dialog" aria-modal="true" aria-label={label} tabIndex={-1} className={`v-modal-panel outline-none ${className}`} style={style}>
        {children}
      </div>
    </div>,
    document.body,
  );
}
