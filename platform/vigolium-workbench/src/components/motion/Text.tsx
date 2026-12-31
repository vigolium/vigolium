'use client';

import { useEffect, useRef, useState } from 'react';
import { prefersReducedMotion } from './env';

/**
 * Rolls each digit from its old value to its new one, then goes back to plain
 * text so the number stays selectable and readable by assistive tech.
 */
export function RollingNumber({ value, className = '', fromZero = false }: {
  value: string | number; className?: string;
  /** Also roll up from zero the first time it appears. */
  fromZero?: boolean;
}) {
  const text = String(value);
  const [shown, setShown] = useState(fromZero ? text.replace(/\d/g, '0') : text);

  useEffect(() => {
    if (shown === text) return;
    const t = setTimeout(() => setShown(text), prefersReducedMotion() ? 0 : 460);
    return () => clearTimeout(t);
  }, [text, shown]);

  if (shown === text) return <span className={`tabular-nums ${className}`}>{text}</span>;

  const old = shown.padStart(text.length, ' ').slice(-text.length);
  return (
    <span className={`tabular-nums v-roll ${className}`}>
      <span className="sr-only">{text}</span>
      {[...text].map((ch, i) => {
        if (!/\d/.test(ch)) return <span key={i} aria-hidden>{ch}</span>;
        const from = /\d/.test(old[i]) ? Number(old[i]) : 0;
        const to = Number(ch);
        const step = to >= from ? 1 : -1;
        const digits = Array.from({ length: Math.abs(to - from) + 1 }, (_, n) => from + n * step);
        if (step < 0) digits.reverse();
        const end = step > 0 ? digits.length - 1 : 0;
        const start = step > 0 ? 0 : digits.length - 1;
        return (
          <span key={`${i}-${from}-${to}`} className="v-roll-digit" aria-hidden>
            <span
              style={{
                ['--roll-from' as string]: `${-start * 100 / digits.length}%`,
                ['--roll-to' as string]: `${-end * 100 / digits.length}%`,
              }}
            >
              {digits.map((d) => <span key={d}>{d}</span>)}
            </span>
          </span>
        );
      })}
    </span>
  );
}

const GLYPHS = '01<>/[]{}#*+=-';

/** Scrambles for a moment when the text changes, never on first render. */
export function DecodeText({ text }: { text: string }) {
  const [out, setOut] = useState(text);
  const prev = useRef(text);
  useEffect(() => {
    if (prev.current === text) return;
    prev.current = text;
    let frame = 0;
    const frames = prefersReducedMotion() ? 1 : 9;
    const t = setInterval(() => {
      frame += 1;
      const solved = Math.floor((frame / frames) * text.length);
      setOut([...text].map((c, i) => (i < solved || !/\w/.test(c) ? c : GLYPHS[Math.floor(Math.random() * GLYPHS.length)])).join(''));
      if (frame >= frames) { clearInterval(t); setOut(text); }
    }, 32);
    return () => { clearInterval(t); setOut(text); };
  }, [text]);
  return <>{out}</>;
}

/** Plays one pulse and ring each time `value` changes after the first render. */
export function Pulse({ value, className = '', children, style }: {
  value: string | number; className?: string; children: React.ReactNode; style?: React.CSSProperties;
}) {
  const [seen, setSeen] = useState({ value, n: 0 });
  if (seen.value !== value) setSeen({ value, n: seen.n + 1 });
  return (
    <span key={seen.n} className={`${seen.n > 0 ? 'v-pulse' : ''} ${className}`} style={style}>{children}</span>
  );
}
