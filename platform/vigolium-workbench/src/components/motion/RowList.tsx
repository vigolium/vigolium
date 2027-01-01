'use client';

import { Children, Component, createRef, type HTMLAttributes, type RefObject } from 'react';
import { canAnimate, EASE_OUT } from './env';

const FADE_MS = 120;

/** Fades a copy of a row React just removed, at the place it used to be. */
function fadeOut(el: HTMLElement, box: DOMRect, cells: number[], tableClass = '') {
  const copy = el.cloneNode(true) as HTMLElement;
  let node = copy;
  if (el.tagName === 'TR') {
    node = document.createElement('table');
    const body = document.createElement('tbody');
    body.append(copy);
    node.append(body);
    node.className = tableClass;
    node.style.tableLayout = 'fixed';
    node.style.borderCollapse = 'collapse';
    [...copy.children].forEach((c, i) => { (c as HTMLElement).style.width = `${cells[i]}px`; });
  }
  node.setAttribute('aria-hidden', 'true');
  node.inert = true;
  Object.assign(node.style, {
    position: 'fixed', left: `${box.left}px`, top: `${box.top}px`, width: `${box.width}px`,
    height: `${box.height}px`, margin: '0', zIndex: '30', pointerEvents: 'none', fontFamily: 'var(--v-font)',
  });
  document.body.append(node);
  const anim = node.animate([{ opacity: 1 }, { opacity: 0 }], { duration: FADE_MS, fill: 'forwards' });
  anim.onfinish = anim.oncancel = () => node.remove();
}

interface RowListProps extends HTMLAttributes<HTMLElement> { as?: 'tbody' | 'div' }
interface Snapshot { rows: Map<HTMLElement, { top: number; box: DOMRect }>; cells: number[] }

/**
 * A row container where a deleted row fades out before the rows below close
 * the gap. Only small removals animate; a new page or filter just swaps. A
 * class because only getSnapshotBeforeUpdate can measure rows right before
 * they go, and typing next to a 500 row table must not measure it every time.
 */
export class RowList extends Component<RowListProps, unknown, Snapshot | null> {
  private root = createRef<HTMLElement>();

  getSnapshotBeforeUpdate(prev: RowListProps): Snapshot | null {
    if (prev.children === this.props.children) return null;
    const removed = Children.count(prev.children) - Children.count(this.props.children);
    const root = this.root.current;
    if (removed < 1 || removed > 3 || !canAnimate(root)) return null;
    const rows = [...root.children] as HTMLElement[];
    return {
      rows: new Map(rows.map((el) => [el, { top: el.offsetTop, box: el.getBoundingClientRect() }])),
      cells: [...(rows[0]?.children ?? [])].map((c) => c.getBoundingClientRect().width),
    };
  }

  componentDidUpdate(_prev: RowListProps, _state: unknown, before: Snapshot | null) {
    if (!before) return;
    const rows = [...before.rows];
    const gone = rows.filter(([el]) => !el.isConnected);
    if (gone.length > 3 || gone.length === rows.length) return;
    const tableClass = this.root.current?.closest('table')?.className;
    for (const [el, { box }] of gone) fadeOut(el, box, before.cells, tableClass);
    for (const [el, { top }] of rows) {
      const dy = el.isConnected ? top - el.offsetTop : 0;
      if (dy > 0) {
        el.animate([{ transform: `translateY(${dy}px)` }, { transform: 'none' }],
          { duration: 200, delay: FADE_MS, easing: EASE_OUT, fill: 'backwards' });
      }
    }
  }

  render() {
    const { as: Tag = 'div', children, ...rest } = this.props;
    return Tag === 'tbody'
      ? <tbody ref={this.root as RefObject<HTMLTableSectionElement>} {...rest}>{children}</tbody>
      : <div ref={this.root as RefObject<HTMLDivElement>} {...rest}>{children}</div>;
  }
}
