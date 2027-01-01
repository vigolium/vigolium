import { act, fireEvent, render, screen } from '@testing-library/react';
import { useRef } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider, useToast } from '@/contexts/ToastContext';
import { Collapse, HoldButton, HOLD_MS, RollingNumber, ToastStack, TooltipLayer, useDismiss } from '..';

const wait = (ms: number) => act(() => { vi.advanceTimersByTime(ms); });

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

describe('HoldButton', () => {
  const setup = (disabled = false) => {
    const onHold = vi.fn();
    render(<HoldButton onHold={onHold} disabled={disabled}>[del]</HoldButton>);
    return { onHold, btn: screen.getByRole('button') };
  };

  it('fires once after the full hold', () => {
    const { onHold, btn } = setup();
    fireEvent.pointerDown(btn, { button: 0 });
    wait(HOLD_MS - 50);
    expect(onHold).not.toHaveBeenCalled();
    wait(50);
    fireEvent.pointerUp(btn);
    fireEvent.click(btn, { detail: 1 });
    expect(onHold).toHaveBeenCalledTimes(1);
  });

  it('does nothing when released early or when the pointer leaves', () => {
    const { onHold, btn } = setup();
    fireEvent.pointerDown(btn, { button: 0 });
    wait(1500);
    fireEvent.pointerUp(btn);
    fireEvent.click(btn, { detail: 1 });
    wait(HOLD_MS);
    fireEvent.pointerDown(btn, { button: 0 });
    fireEvent.pointerLeave(btn);
    wait(HOLD_MS);
    expect(onHold).not.toHaveBeenCalled();
  });

  it('works from the keyboard and ignores key repeat', () => {
    const { onHold, btn } = setup();
    fireEvent.keyDown(btn, { key: 'Enter' });
    wait(1000);
    fireEvent.keyDown(btn, { key: 'Enter', repeat: true });
    wait(1000);
    fireEvent.keyUp(btn, { key: 'Enter' });
    expect(onHold).toHaveBeenCalledTimes(1);
  });

  it('asks assistive tech for a second click', () => {
    const { onHold, btn } = setup();
    fireEvent.click(btn, { detail: 0 });
    expect(onHold).not.toHaveBeenCalled();
    fireEvent.click(btn, { detail: 0 });
    expect(onHold).toHaveBeenCalledTimes(1);
  });

  it('stays inert while disabled', () => {
    const { onHold, btn } = setup(true);
    fireEvent.pointerDown(btn, { button: 0 });
    wait(HOLD_MS);
    expect(onHold).not.toHaveBeenCalled();
  });
});

describe('RollingNumber', () => {
  it('always exposes the new value and settles to plain text', () => {
    const { container, rerender } = render(<RollingNumber value="1,204" />);
    expect(container.textContent).toBe('1,204');
    rerender(<RollingNumber value="998" />);
    expect(container.querySelector('.sr-only')?.textContent).toBe('998');
    wait(500);
    expect(container.textContent).toBe('998');
  });
});

describe('Collapse', () => {
  it('unmounts its contents after closing', () => {
    const { rerender } = render(<Collapse open><p>body</p></Collapse>);
    rerender(<Collapse open={false}><p>body</p></Collapse>);
    expect(screen.queryByText('body')).not.toBeNull();
    wait(200);
    expect(screen.queryByText('body')).toBeNull();
  });
});

describe('ToastStack', () => {
  function Fire() {
    const { toast } = useToast();
    return <button onClick={() => toast('saved', 'success')}>fire</button>;
  }
  it('holds toasts while hovered and lets them go afterwards', () => {
    render(<ToastProvider><Fire /><ToastStack /></ToastProvider>);
    fireEvent.click(screen.getByText('fire'));
    fireEvent.pointerEnter(screen.getByRole('status'));
    wait(10_000);
    expect(screen.queryByText('saved')).not.toBeNull();
    fireEvent.pointerLeave(screen.getByRole('status'));
    wait(2000);
    wait(200);
    expect(screen.queryByText('saved')).toBeNull();
  });
});

describe('TooltipLayer', () => {
  it('waits for the first tooltip, shows the neighbour at once, and restores titles', () => {
    render(<><button title="Refresh list">a</button><button title="Collapse">b</button><TooltipLayer /></>);
    const [a, b] = screen.getAllByRole('button');
    fireEvent.pointerOver(a);
    wait(200);
    expect(document.querySelector('.v-tooltip')).toBeNull();
    wait(250);
    expect(document.querySelector('.v-tooltip')?.textContent).toBe('Refresh list');
    fireEvent.pointerOver(b);
    wait(1);
    expect(a.getAttribute('title')).toBe('Refresh list');
    expect(document.querySelector('.v-tooltip')?.textContent).toBe('Collapse');
  });
});

describe('useDismiss', () => {
  it('closes on Escape or an outside press, and keeps that Escape from the page', () => {
    const onClose = vi.fn();
    const pageKey = vi.fn();
    function Menu({ open }: { open: boolean }) {
      const ref = useRef<HTMLDivElement>(null);
      useDismiss(ref, open, onClose);
      return <div ref={ref}>menu</div>;
    }
    window.addEventListener('keydown', pageKey);
    const { rerender } = render(<Menu open />);
    fireEvent.mouseDown(screen.getByText('menu'));
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.mouseDown(document.body);
    fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(2);
    expect(pageKey).not.toHaveBeenCalled();
    rerender(<Menu open={false} />);
    fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(2);
    expect(pageKey).toHaveBeenCalledTimes(1);
    window.removeEventListener('keydown', pageKey);
  });
});
