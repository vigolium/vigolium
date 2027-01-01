'use client';

import { createContext, useContext, useState, useCallback, useEffect, useMemo, useRef, type ReactNode } from 'react';

type ToastType = 'success' | 'error' | 'info';

export interface Toast {
  id: string;
  message: string;
  type: ToastType;
  /** Set while it fades out. */
  leaving?: boolean;
}

interface ToastContextValue {
  toast: (message: string, type?: ToastType) => void;
  toasts: Toast[];
  dismiss: (id: string) => void;
  /** Stop and restart the timers, so a toast being read stays put. */
  hold: () => void;
  release: () => void;
}

const ToastContext = createContext<ToastContextValue | undefined>(undefined);

const SHOW_MS = 4000;
const LEAVE_MS = 180;
let nextId = 0;

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const timers = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());
  const held = useRef(false);

  const setTimer = useCallback((id: string, fn: () => void, ms: number) => {
    clearTimeout(timers.current.get(id));
    timers.current.set(id, setTimeout(fn, ms));
  }, []);

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.map((t) => (t.id === id ? { ...t, leaving: true } : t)));
    setTimer(id, () => {
      timers.current.delete(id);
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, LEAVE_MS);
  }, [setTimer]);

  const toast = useCallback((message: string, type: ToastType = 'info') => {
    const id = `toast-${++nextId}`;
    setToasts((prev) => [...prev, { id, message, type }]);
    if (!held.current) setTimer(id, () => dismiss(id), SHOW_MS);
  }, [dismiss, setTimer]);

  const live = useRef<Toast[]>([]);
  useEffect(() => { live.current = toasts; }, [toasts]);

  const hold = useCallback(() => {
    held.current = true;
    for (const t of live.current) if (!t.leaving) clearTimeout(timers.current.get(t.id));
  }, []);
  const release = useCallback(() => {
    if (!held.current) return;
    held.current = false;
    for (const t of live.current) if (!t.leaving) setTimer(t.id, () => dismiss(t.id), SHOW_MS / 2);
  }, [dismiss, setTimer]);

  useEffect(() => {
    return () => {
      timers.current.forEach((t) => clearTimeout(t));
    };
  }, []);

  const value = useMemo<ToastContextValue>(
    () => ({ toast, toasts, dismiss, hold, release }),
    [toast, toasts, dismiss, hold, release],
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}
