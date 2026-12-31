'use client';

import { useRef, type HTMLAttributes } from 'react';
import { canAnimate, EASE_OUT, useIsoLayoutEffect } from './env';

interface Box { id: string; x: number; y: number; w: number; h: number }

const GLIDE_MS = 220;

// Pages mount their own tab bars, so the last position has to outlive them, and
// a route change can remount a bar mid-glide.
const remembered = new Map<string, Box>();
const gliding = new Map<string, { from: Box; to: string; start: number }>();

const COPIED = [
  'backgroundColor', 'borderRadius', 'boxShadow',
  'borderTop', 'borderRight', 'borderBottom', 'borderLeft',
] as const;

interface TabGroupProps extends HTMLAttributes<HTMLDivElement> {
  /** Remember the active tab across remounts under this key. */
  memoryKey?: string;
}

/**
 * Glides the highlight from the old tab to the new one. Mark the active child
 * with `data-active`. The moving piece copies that child's own background and
 * border and is hidden once it lands, so a settled tab bar looks exactly as
 * the page styled it.
 */
export function TabGroup({ memoryKey, className = '', children, ...rest }: TabGroupProps) {
  const root = useRef<HTMLDivElement>(null);
  const ghost = useRef<HTMLSpanElement>(null);
  const last = useRef<Box | null>(null);
  const cancel = useRef<(() => void) | null>(null);

  useIsoLayoutEffect(() => {
    const el = root.current?.querySelector<HTMLElement>('[data-active="true"]');
    if (!root.current || !el) {
      last.current = null;
      return;
    }
    const r = el.getBoundingClientRect();
    const o = root.current.getBoundingClientRect();
    const to: Box = {
      id: el.dataset.tab ?? el.textContent ?? '',
      x: r.left - o.left - root.current.clientLeft + root.current.scrollLeft,
      y: r.top - o.top - root.current.clientTop + root.current.scrollTop,
      w: r.width,
      h: r.height,
    };
    const cut = !last.current && memoryKey ? gliding.get(memoryKey) : undefined;
    const elapsed = cut && cut.to === to.id ? performance.now() - cut.start : GLIDE_MS;
    const from = elapsed < GLIDE_MS ? cut!.from : last.current ?? (memoryKey ? remembered.get(memoryKey) : undefined);
    last.current = to;
    if (memoryKey) remembered.set(memoryKey, to);
    const g = ghost.current;
    if (!from || from.id === to.id || !canAnimate(g)) return;

    cancel.current?.();
    // Read the settled colours, not the first frame of a colour transition.
    const transition = el.style.transition;
    el.style.transition = 'none';
    const cs = getComputedStyle(el);
    for (const p of COPIED) g.style[p] = cs[p];
    el.style.transition = transition;

    el.dataset.gliding = 'true';
    g.style.display = 'block';
    const frame = (b: Box) => ({
      transform: `translate(${b.x}px, ${b.y}px)`, width: `${b.w}px`, height: `${b.h}px`,
    });
    const anim = g.animate([frame(from), frame(to)], { duration: GLIDE_MS, easing: EASE_OUT, fill: 'both' });
    if (elapsed < GLIDE_MS) anim.currentTime = elapsed;
    else if (memoryKey) gliding.set(memoryKey, { from, to: to.id, start: performance.now() });
    const done = () => {
      delete el.dataset.gliding;
      g.style.display = 'none';
      cancel.current = null;
    };
    anim.onfinish = done;
    cancel.current = () => { anim.onfinish = null; anim.cancel(); done(); };
  });

  useIsoLayoutEffect(() => () => cancel.current?.(), []);

  return (
    <div ref={root} className={`relative ${className}`} {...rest}>
      {/* First, so `divide-y` on the group still sees the last tab as last. */}
      <span ref={ghost} aria-hidden className="v-tab-ghost" />
      {children}
    </div>
  );
}
