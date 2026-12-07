import assert from 'node:assert/strict';
import test from 'node:test';
import { getAllCookies } from '../js/cookie_helpers.js';

test('getAllCookies retries without partitionKey when the browser rejects it', () => {
  const previousChrome = globalThis.chrome;
  const calls = [];
  const expectedCookies = [{ name: 'session', value: 'value' }];
  let lastError;
  let result;

  globalThis.chrome = {
    runtime: {
      get lastError() {
        return lastError;
      },
    },
    cookies: {
      getAll(details, callback) {
        calls.push(details);
        if (details.partitionKey) {
          lastError = { message: 'Unsupported partitionKey filter' };
          callback(undefined);
        } else {
          lastError = undefined;
          callback(expectedCookies);
        }
      },
    },
  };

  try {
    getAllCookies({ url: 'https://example.test' }, (cookies) => {
      result = cookies;
    });

    assert.equal(calls.length, 2);
    assert.deepEqual(calls[0], { url: 'https://example.test', partitionKey: {} });
    assert.deepEqual(calls[1], { url: 'https://example.test' });
    assert.deepEqual(result, expectedCookies);
  } finally {
    if (previousChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = previousChrome;
  }
});

test('getAllCookies retries when the browser throws for an unsupported partitionKey', () => {
  const previousChrome = globalThis.chrome;
  const calls = [];
  const expectedCookies = [{ name: 'session', value: 'value' }];

  globalThis.chrome = {
    runtime: {},
    cookies: {
      getAll(details, callback) {
        calls.push(details);
        if (details.partitionKey) {
          throw new TypeError("Error at parameter 'details': Unexpected property: 'partitionKey'.");
        }
        callback(expectedCookies);
      },
    },
  };

  try {
    getAllCookies({ url: 'https://example.test' }, (cookies) => {
      assert.deepEqual(cookies, expectedCookies);
    });

    assert.equal(calls.length, 2);
    assert.deepEqual(calls[0], { url: 'https://example.test', partitionKey: {} });
    assert.deepEqual(calls[1], { url: 'https://example.test' });
  } finally {
    if (previousChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = previousChrome;
  }
});
