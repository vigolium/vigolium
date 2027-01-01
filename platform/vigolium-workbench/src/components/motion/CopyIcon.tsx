'use client';

import { useState } from 'react';
import { Copy, type LucideIcon } from 'lucide-react';

/** A check mark whose stroke draws itself. */
export function CheckDraw({ className = 'w-3 h-3', badge = false }: { className?: string; badge?: boolean }) {
  return (
    <svg className={`v-check-draw shrink-0 ${className}`} viewBox="0 0 24 24" fill="none" aria-hidden>
      {badge && <circle className="v-check-badge" cx="12" cy="12" r="11" fill="currentColor" />}
      <path
        d={badge ? 'M7 12.5l3.5 3.5L17 9' : 'M20 6 9 17l-5-5'}
        pathLength={1}
        stroke={badge ? 'var(--v-bg)' : 'currentColor'}
        strokeWidth={badge ? 2.5 : 2}
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/** Copy icon that blurs and turns into a drawn check mark. */
export function CopyIcon({ copied, icon: Icon = Copy, className = 'w-3 h-3' }: {
  copied: boolean; icon?: LucideIcon; className?: string;
}) {
  return (
    <span className={`v-icon-swap ${className}`} data-swapped={copied || undefined}>
      <Icon />
      <span className="v-icon-swap-next">{copied && <CheckDraw className="w-full h-full" />}</span>
    </span>
  );
}

/** Small text button that copies `text` and says so for a moment. */
export function CopyButton({ text, label = 'copy', icon, className }: {
  text: string | (() => string); label?: string; icon?: LucideIcon; className?: string;
}) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(typeof text === 'function' ? text() : text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  return (
    <button onClick={copy} className={className}>
      <CopyIcon copied={copied} icon={icon} className="w-2.5 h-2.5 mr-0.5" />{copied ? 'copied!' : label}
    </button>
  );
}
