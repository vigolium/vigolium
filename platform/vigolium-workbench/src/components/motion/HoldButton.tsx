'use client';

import { useEffect, useRef, useState, type ReactNode } from 'react';

export const HOLD_MS = 2000;

interface HoldButtonProps {
  onHold: () => void;
  disabled?: boolean;
  className?: string;
  title?: string;
  children: ReactNode;
}

/**
 * Runs `onHold` after a two second press (pointer, Enter or Space). Letting go
 * early drains the fill. Assistive tech sends bare clicks that cannot be held,
 * so those ask for a second click instead.
 */
export function HoldButton({ onHold, disabled, className = '', title = `Hold for ${HOLD_MS / 1000} seconds`, children }: HoldButtonProps) {
  const [holding, setHolding] = useState(false);
  const [hint, setHint] = useState('');
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const hintTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const armed = useRef(false);

  useEffect(() => () => { clearTimeout(timer.current); clearTimeout(hintTimer.current); }, []);

  const showHint = (text: string, ms: number) => {
    setHint(text);
    clearTimeout(hintTimer.current);
    hintTimer.current = setTimeout(() => { setHint(''); armed.current = false; }, ms);
  };
  const start = () => {
    if (disabled || holding) return;
    setHint('');
    setHolding(true);
    timer.current = setTimeout(() => { setHolding(false); onHold(); }, HOLD_MS);
  };
  const stop = () => {
    if (!holding) return;
    clearTimeout(timer.current);
    setHolding(false);
    showHint('keep holding', 1400);
  };
  const isKey = (key: string) => key === 'Enter' || key === ' ';

  return (
    <button
      type="button"
      disabled={disabled}
      title={title}
      className={`v-hold ${className}`}
      style={{ ['--hold-ms' as string]: `${HOLD_MS}ms` }}
      data-holding={holding || undefined}
      onPointerDown={(e) => { if (e.button === 0) start(); }}
      onPointerUp={stop}
      onPointerLeave={stop}
      onPointerCancel={stop}
      onBlur={stop}
      onContextMenu={(e) => { if (holding) e.preventDefault(); }}
      onKeyDown={(e) => { if (isKey(e.key)) { e.preventDefault(); if (!e.repeat) start(); } }}
      onKeyUp={(e) => { if (isKey(e.key)) { e.preventDefault(); stop(); } }}
      onClick={(e) => {
        e.stopPropagation();
        if (e.detail !== 0) return;
        if (armed.current) { armed.current = false; setHint(''); onHold(); return; }
        showHint('press again', 4000);
        armed.current = true;
      }}
    >
      <span className="v-hold-fill" aria-hidden />
      <span className="v-hold-label" data-off={!!hint || undefined}>{children}</span>
      <span className="v-hold-label" data-off={!hint || undefined} aria-live="polite">{hint}</span>
    </button>
  );
}
