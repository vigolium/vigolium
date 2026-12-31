'use client';

import { useRef, type HTMLAttributes, type RefObject } from 'react';
import { canAnimate, EASE_OUT, useIsoLayoutEffect } from './env';

const FADE_MS = 120;

/** Fades a copy of a row React just removed, at the place it used to be. */
function fadeOut(el: HTMLElement, box: DOMRect, cells: number[]) {
  const copy = el.cloneNode(true) as HTMLElement;
  let node = copy;
  if (el.tagName === 'TR') {
    node = document.createElement('table');
    const body = document.createElement('tbody');
    body.append(copy);
    node.append(body);
    node.className = 'text-xs';
    node.style.tableLayout = 'fixed';
    node.style.borderCollapse = 'collapse';
    [...copy.children].forEach((c, i) => { (c as HTMLElement).style.width = `${cells[i]}px`; });
  }
  node.setAttribute('aria-hidden', 'true');
  node.inert = true;
  Object.assign(node.style, {
    position: 'fixed', left: `${box.left}px`, top: `${box.top}px`, width: `${box.width}px`,
    height: `${box.height}px`, margin: '0', zIndex: '30', pointerEvents: 'none', fontFamily: 'inherit',
  });
  document.body.append(node);
  const anim = node.animate([{ opacity: 1 }, { opacity: 0 }], { duration: FADE_MS, fill: 'forwards' });
  anim.onfinish = anim.oncancel = () => node.remove();
}

interface RowListProps extends HTMLAttributes<HTMLElement> { as?: 'tbody' | 'div' }

/**
 * A row container where a deleted row fades out before the rows below close
 * the gap. Only small removals animate; a new page or filter just swaps.
 */
export function RowList({ as: Tag = 'div', children, ...rest }: RowListProps) {
  const ref = useRef<HTMLElement>(null);
  const before = useRef(new Map<HTMLElement, { top: number; box: DOMRect }>());
  const cells = useRef<number[]>([]);

  useIsoLayoutEffect(() => {
    const root = ref.current;
    if (!root) return;
    const rows = [...root.children] as HTMLElement[];
    const old = before.current;
    const gone = [...old.keys()].filter((el) => !el.isConnected);
    const kept = rows.filter((el) => old.has(el));
    if (gone.length > 0 && gone.length <= 3 && kept.length > 0 && canAnimate(root)) {
      for (const el of gone) fadeOut(el, old.get(el)!.box, cells.current);
      for (const el of kept) {
        const dy = old.get(el)!.top - el.offsetTop;
        if (dy > 0) {
          el.animate([{ transform: `translateY(${dy}px)` }, { transform: 'none' }],
            { duration: 200, delay: FADE_MS, easing: EASE_OUT, fill: 'backwards' });
        }
      }
    }
    before.current = new Map(rows.map((el) => [el, { top: el.offsetTop, box: el.getBoundingClientRect() }]));
    cells.current = rows[0] ? [...rows[0].children].map((c) => c.getBoundingClientRect().width) : [];
  });

  return Tag === 'tbody'
    ? <tbody ref={ref as RefObject<HTMLTableSectionElement>} {...rest}>{children}</tbody>
    : <div ref={ref as RefObject<HTMLDivElement>} {...rest}>{children}</div>;
}
