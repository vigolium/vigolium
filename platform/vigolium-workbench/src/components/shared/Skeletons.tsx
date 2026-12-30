'use client';

import type { CSSProperties } from 'react';

interface SkeletonProps {
  width?: number | string;
  height?: number | string;
  className?: string;
  style?: CSSProperties;
  rounded?: boolean;
}

export function Skeleton({ width, height = 12, className = '', style, rounded }: SkeletonProps) {
  return (
    <span
      className={`v-skeleton ${rounded ? 'rounded-full' : ''} ${className}`.trim()}
      style={{
        display: 'inline-block',
        width: typeof width === 'number' ? `${width}px` : width ?? '100%',
        height: typeof height === 'number' ? `${height}px` : height,
        ...style,
      }}
      aria-hidden="true"
    />
  );
}

interface TableSkeletonProps {
  rows?: number;
  columns?: Array<number | string>;
  showHeader?: boolean;
  className?: string;
}

export function TableSkeleton({
  rows = 10,
  columns = ['10%', '12%', '20%', '40%', '18%'],
  showHeader = true,
  className = '',
}: TableSkeletonProps) {
  return (
    <div className={`w-full ${className}`.trim()} aria-busy="true" aria-live="polite">
      {showHeader && (
        <div
          className="flex items-center gap-3 px-3 py-1.5 border-b"
          style={{ borderColor: 'var(--v-border)', backgroundColor: 'var(--v-surface)' }}
        >
          {columns.map((w, i) => (
            <Skeleton key={i} width={w} height={10} />
          ))}
        </div>
      )}
      {Array.from({ length: rows }).map((_, r) => (
        <div
          key={r}
          className="flex items-center gap-3 px-3 py-1.5 border-b"
          style={{
            borderColor: 'var(--v-border)',
            opacity: 1 - r * 0.05,
          }}
        >
          {columns.map((w, c) => (
            <Skeleton key={c} width={w} height={10} />
          ))}
        </div>
      ))}
    </div>
  );
}
