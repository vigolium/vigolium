import { flushSync } from 'react-dom';
import { prefersReducedMotion } from '@/components/motion/env';

let lastPress: { x: number; y: number; at: number } | null = null;
if (typeof document !== 'undefined') {
  document.addEventListener('pointerdown', (e) => { lastPress = { x: e.clientX, y: e.clientY, at: e.timeStamp }; }, true);
}

/** Where the change was asked for: a recent press, else the focused control. */
function origin(): { x: number; y: number } {
  if (lastPress && performance.now() - lastPress.at < 1000) return lastPress;
  const box = document.activeElement?.getBoundingClientRect();
  return box ? { x: box.left + box.width / 2, y: box.top + box.height / 2 } : { x: innerWidth, y: 0 };
}

/** Applies a theme change behind a circle that opens from the pressed control. */
export function themeWipe(apply: () => void) {
  if (typeof document.startViewTransition !== 'function' || prefersReducedMotion()) {
    apply();
    return;
  }
  const { x, y } = origin();
  const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  const root = document.documentElement;
  root.classList.add('v-theme-wipe');
  const transition = document.startViewTransition(() => flushSync(apply));
  transition.ready.then(() => {
    root.animate(
      { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
      { duration: 300, easing: 'ease-in-out', pseudoElement: '::view-transition-new(root)' },
    );
  }).catch(() => { /* skipped by a newer change; the theme is already applied */ });
  transition.finished.finally(() => root.classList.remove('v-theme-wipe'));
}
