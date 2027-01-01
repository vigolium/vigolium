'use client';

import { useEffect, useRef, useState, type CSSProperties, type ReactNode, type RefObject } from 'react';

/** Keeps something mounted for `ms` after it closes so it can animate out. */
export function usePresence(open: boolean, ms = 120): { mounted: boolean; closing: boolean } {
  const [lingering, setLingering] = useState(false);
  const [wasOpen, setWasOpen] = useState(open);
  if (open !== wasOpen) {
    setWasOpen(open);
    setLingering(!open);
  }
  useEffect(() => {
    if (!lingering) return;
    const t = setTimeout(() => setLingering(false), ms);
    return () => clearTimeout(t);
  }, [lingering, ms]);
  return { mounted: open || lingering, closing: !open && lingering };
}

/** Closes an open menu on a press outside `ref` or on Escape, before the page sees that Escape. */
export function useDismiss(ref: RefObject<HTMLElement | null>, open: boolean, onDismiss: () => void) {
  const dismiss = useRef(onDismiss);
  useEffect(() => { dismiss.current = onDismiss; });
  useEffect(() => {
    if (!open) return;
    const press = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) dismiss.current();
    };
    const key = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.stopPropagation();
      dismiss.current();
    };
    document.addEventListener('mousedown', press);
    document.addEventListener('keydown', key, true);
    return () => {
      document.removeEventListener('mousedown', press);
      document.removeEventListener('keydown', key, true);
    };
  }, [open, ref]);
}

interface PopProps {
  open: boolean;
  /** Corner that touches the trigger; the menu grows out of it. */
  origin?: 'top left' | 'top right';
  className?: string;
  style?: CSSProperties;
  children: ReactNode;
}

/** A menu surface that scales out of its trigger and back into it. */
export function Pop({ open, origin = 'top left', className = '', style, children }: PopProps) {
  const { mounted, closing } = usePresence(open);
  if (!mounted) return null;
  return (
    <div
      className={`v-pop ${className}`}
      data-closing={closing || undefined}
      inert={closing}
      style={{ ...style, transformOrigin: origin }}
    >
      {children}
    </div>
  );
}

/**
 * Opens and closes by animating height; contents unmount once closed. Pass a
 * function in long lists so closed sections build nothing.
 */
export function Collapse({ open, className = '', children }: {
  open: boolean; className?: string; children: ReactNode | (() => ReactNode);
}) {
  const { mounted, closing } = usePresence(open, 180);
  // Sections that start open are just there; only a toggle animates.
  const [startedOpen, setStartedOpen] = useState(open);
  if (startedOpen && !open) setStartedOpen(false);
  if (!mounted) return null;
  return (
    <div className="v-collapse" data-still={startedOpen || undefined} data-closing={closing || undefined} inert={closing}>
      <div className={className}>{typeof children === 'function' ? children() : children}</div>
    </div>
  );
}
