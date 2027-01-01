import { Copy, type LucideIcon } from 'lucide-react';

/** A check mark whose stroke draws itself. */
function CheckDraw() {
  return (
    <svg className="v-check-draw w-full h-full" viewBox="0 0 24 24" fill="none" aria-hidden>
      <path d="M20 6 9 17l-5-5" pathLength={1} stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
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
      <span className="v-icon-swap-next">{copied && <CheckDraw />}</span>
    </span>
  );
}
