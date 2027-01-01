const BAR_CHARS = 16;

/**
 * A block-character bar. It shrinks with the card so the count and percentage
 * after it stay visible, and keeps bars in proportion when it does. `labelPx`
 * is the fixed label column; the rest is the row's gaps and numbers.
 */
export function blockBar(ratio: number, labelPx: number): { text: string; width?: string } {
  if (Math.round(ratio * BAR_CHARS) === 0) return { text: '\u2591' };
  return {
    text: '\u2588'.repeat(BAR_CHARS),
    width: `calc(min(${BAR_CHARS}ch, 100% - ${labelPx + 24}px - 10ch) * ${ratio})`,
  };
}
