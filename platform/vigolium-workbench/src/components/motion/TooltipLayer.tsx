'use client';

import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useIsoLayoutEffect } from './env';

const FIRST_DELAY = 400;
const WARM_MS = 300;

/**
 * Draws every `title` in the app as a themed tooltip. The first one waits a
 * moment; moving on to a neighbour shows the next at once. The attribute is
 * put back on leave, so markup keeps using plain `title`.
 */
export function TooltipLayer() {
  const [tip, setTip] = useState<{ text: string; box: DOMRect; warm: boolean } | null>(null);
  const bubble = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let target: HTMLElement | null = null;
    let text = '';
    let shown = false;
    let closedAt = -Infinity;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const watcher = new MutationObserver(() => {
      // React changed the label while it was hovered ("Collapse" to "Expand").
      const next = target?.getAttribute('title');
      if (!target || !next) return;
      text = next;
      target.removeAttribute('title');
      if (shown) setTip({ text, box: target.getBoundingClientRect(), warm: true });
    });

    const close = () => {
      if (!target) return;
      clearTimeout(timer);
      watcher.disconnect();
      if (!target.hasAttribute('title')) target.setAttribute('title', text);
      if (shown) closedAt = performance.now();
      target = null;
      shown = false;
      setTip(null);
    };
    const open = (el: HTMLElement) => {
      close();
      text = el.getAttribute('title') ?? '';
      if (!text) return;
      target = el;
      // Without its title an icon-only button would lose its name.
      const visible = (el.textContent ?? '').trim();
      if (!visible && !el.hasAttribute('aria-label')) el.setAttribute('aria-label', text);
      el.removeAttribute('title');
      watcher.observe(el, { attributes: true, attributeFilter: ['title'] });
      if (visible === text && el.scrollWidth <= el.clientWidth) return;
      const warm = performance.now() - closedAt < WARM_MS;
      timer = setTimeout(() => {
        if (!el.isConnected) return;
        shown = true;
        setTip({ text, box: el.getBoundingClientRect(), warm });
      }, warm ? 0 : FIRST_DELAY);
    };
    const over = (e: PointerEvent) => {
      if (e.pointerType === 'touch') return;
      const at = e.target as Element;
      if (target?.contains(at)) return;
      const el = at.closest?.<HTMLElement>('[title]');
      if (el) open(el); else close();
    };
    const focus = (e: FocusEvent) => {
      const el = e.target as HTMLElement;
      if (el.matches?.(':focus-visible') && el.hasAttribute('title')) open(el);
    };
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') close(); };

    document.addEventListener('pointerover', over);
    document.addEventListener('focusin', focus);
    document.addEventListener('focusout', close);
    document.addEventListener('pointerdown', close);
    document.addEventListener('keydown', key);
    window.addEventListener('scroll', close, true);
    document.documentElement.addEventListener('pointerleave', close);
    return () => {
      close();
      document.removeEventListener('pointerover', over);
      document.removeEventListener('focusin', focus);
      document.removeEventListener('focusout', close);
      document.removeEventListener('pointerdown', close);
      document.removeEventListener('keydown', key);
      window.removeEventListener('scroll', close, true);
      document.documentElement.removeEventListener('pointerleave', close);
    };
  }, []);

  useIsoLayoutEffect(() => {
    const el = bubble.current;
    if (!el || !tip) return;
    const { offsetWidth: w, offsetHeight: h } = el;
    const below = tip.box.bottom + 6 + h < window.innerHeight;
    const left = Math.max(6, Math.min(tip.box.left + tip.box.width / 2 - w / 2, window.innerWidth - w - 6));
    el.style.left = `${left}px`;
    el.style.top = `${below ? tip.box.bottom + 6 : tip.box.top - h - 6}px`;
    el.style.transformOrigin = `${tip.box.left + tip.box.width / 2 - left}px ${below ? 0 : h}px`;
  }, [tip]);

  if (!tip) return null;
  return createPortal(
    <div ref={bubble} className="v-tooltip" data-warm={tip.warm || undefined} aria-hidden>{tip.text}</div>,
    document.body,
  );
}
