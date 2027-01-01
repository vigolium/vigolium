'use client';

import { createContext, useContext, useState, useCallback, useMemo, type ReactNode } from 'react';
import {
  type ColorScheme,
  COLOR_SCHEMES,
  DEFAULT_DARK_SCHEME,
  DEFAULT_LIGHT_SCHEME,
  getScheme,
  applySchemeVars,
} from '@/lib/colorSchemes';
import { useIsoLayoutEffect } from '@/components/motion/env';
import { themeWipe } from '@/components/motion/themeWipe';

export type ThemeId = 'dark' | 'light';

interface ThemeContextValue {
  themeId: ThemeId;
  schemeId: string;
  scheme: ColorScheme;
  setScheme: (id: string) => void;
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextValue | undefined>(undefined);

const SCHEME_KEY = 'vigolium_scheme';
const LAST_DARK_KEY = 'vigolium_last_dark';
const LAST_LIGHT_KEY = 'vigolium_last_light';
const OLD_THEME_KEY = 'vigolium_theme';

// On the root, so tooltips, toasts and dialogs outside the page layout match it.
const FONTS: Record<ThemeId, string> = {
  dark: '"JetBrains Mono", "Fira Code", monospace',
  light: '"IBM Plex Mono", "JetBrains Mono", monospace',
};

function applyScheme(s: ColorScheme) {
  applySchemeVars(s.colors);
  document.documentElement.style.setProperty('--v-font', FONTS[s.base]);
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [schemeId, setSchemeId] = useState(DEFAULT_DARK_SCHEME);

  useIsoLayoutEffect(() => {
    const stored = localStorage.getItem(SCHEME_KEY);
    if (stored && COLOR_SCHEMES.some(s => s.id === stored)) {
      if (stored !== schemeId) setSchemeId(stored);
      applyScheme(getScheme(stored));
    } else {
      // Migrate from old theme key
      const old = localStorage.getItem(OLD_THEME_KEY);
      const migrated = old === 'light' ? DEFAULT_LIGHT_SCHEME : DEFAULT_DARK_SCHEME;
      if (migrated !== schemeId) setSchemeId(migrated);
      localStorage.setItem(SCHEME_KEY, migrated);
      const s = getScheme(migrated);
      applyScheme(s);
      localStorage.setItem(s.base === 'dark' ? LAST_DARK_KEY : LAST_LIGHT_KEY, migrated);
    }
    // Run once on mount; setScheme handles updates afterward.
  }, []);

  const scheme = getScheme(schemeId);
  const themeId = scheme.base;

  const setScheme = useCallback((id: string) => {
    const s = getScheme(id);
    localStorage.setItem(SCHEME_KEY, s.id);
    localStorage.setItem(s.base === 'dark' ? LAST_DARK_KEY : LAST_LIGHT_KEY, s.id);
    themeWipe(() => {
      setSchemeId(s.id);
      applyScheme(s);
    });
  }, []);

  const toggleTheme = useCallback(() => {
    if (themeId === 'dark') {
      const target = localStorage.getItem(LAST_LIGHT_KEY) || DEFAULT_LIGHT_SCHEME;
      setScheme(target);
    } else {
      const target = localStorage.getItem(LAST_DARK_KEY) || DEFAULT_DARK_SCHEME;
      setScheme(target);
    }
  }, [themeId, setScheme]);

  const value = useMemo<ThemeContextValue>(
    () => ({ themeId, schemeId, scheme, setScheme, toggleTheme }),
    [themeId, schemeId, scheme, setScheme, toggleTheme],
  );

  return (
    <ThemeContext.Provider value={value}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used within ThemeProvider');
  return ctx;
}
