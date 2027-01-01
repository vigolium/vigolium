import { createContext, useContext, useState, useCallback, useLayoutEffect, type ReactNode } from "react";
import { themeWipe } from "../motion";

export type Theme = "light" | "dark";

const STORAGE_KEY = "vg_report_theme";

interface ThemeContextValue {
  theme: Theme;
  toggle: () => void;
}

const ThemeContext = createContext<ThemeContextValue>({
  theme: "light",
  toggle: () => {},
});

function readInitial(): Theme {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === "dark" || stored === "light") return stored;
  } catch {}
  return "light";
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(readInitial);

  // Layout effect: the wipe photographs the page as soon as this commits.
  useLayoutEffect(() => {
    // Design uses the presence of data-theme="light" to switch from the
    // default dark palette. Our light is :root default, so we write the
    // attribute explicitly for clarity + persistence.
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem(STORAGE_KEY, theme);
    } catch {}
  }, [theme]);

  const toggle = useCallback(() => {
    themeWipe(() => setTheme((t) => (t === "light" ? "dark" : "light")));
  }, []);

  return (
    <ThemeContext.Provider value={{ theme, toggle }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  return useContext(ThemeContext);
}
