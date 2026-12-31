/**
 * Width of a block-character bar. It shrinks with the card so the count and
 * percentage after it stay visible, and keeps bars in proportion when it does.
 * `labelPx` is the fixed label column; the rest is the row's gaps and numbers.
 */
export function barWidth(ratio: number, labelPx: number, maxChars = 16): string {
  return `calc(min(${maxChars}ch, 100% - ${labelPx + 24}px - 10ch) * ${ratio})`;
}
