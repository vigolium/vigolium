import { describe, expect, test } from 'vitest';
import { isURLLike } from '../utils';

describe('isURLLike', () => {
  test.each([
    '/api/users', 'https://example.test/a', '//cdn.example.test/x.js', 'api/users', 'v1/items',
    'handler.php', 'ajax.aspx', 'data.json', 'feed.xml', 'graphql', 'GraphQL',
  ])('accepts %s', (value) => {
    expect(isURLLike(value)).toBe(true);
  });

  test.each([
    'capital', 'interest', 'restore', 'endpointless', 'v1', 'api', 'rest',
    'www.example.com', 'a.b.c', 'data.min.json', 'example.com', 'hello world',
    '<div>', '.json', '#top', 'icon.svg', 'x', '/', 'http://', '12345',
  ])('rejects %s', (value) => {
    expect(isURLLike(value)).toBe(false);
  });
});
