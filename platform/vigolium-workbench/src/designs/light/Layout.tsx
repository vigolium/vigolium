import type { ReactNode } from 'react';

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <div
      className="v-stage min-h-screen flex flex-col"
      style={{
        backgroundColor: 'var(--v-bg, #f6edda)',
        color: 'var(--v-text, #005661)',
        fontFamily: 'var(--v-font)',
      }}
    >
      {children}
    </div>
  );
}
