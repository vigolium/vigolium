import { useEffect, useLayoutEffect } from 'react';

/** Layout effect in the browser, plain effect during the static export render. */
export const useIsoLayoutEffect = typeof window !== 'undefined' ? useLayoutEffect : useEffect;

export function prefersReducedMotion(): boolean {
  return typeof window !== 'undefined'
    && !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
}

/** False where the Web Animations API is missing (older browsers, happy-dom). */
export function canAnimate(el: Element | null | undefined): el is HTMLElement {
  return !!el && typeof (el as HTMLElement).animate === 'function' && !prefersReducedMotion();
}

export const EASE_OUT = 'cubic-bezier(0.2, 0.8, 0.2, 1)';
