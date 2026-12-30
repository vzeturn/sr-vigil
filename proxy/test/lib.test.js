import assert from 'node:assert/strict';
import { test } from 'node:test';
import { issueToken, verifyToken } from '../src/lib.js';

test('tokens verify only when signed with the secret', async () => {
  const t = await issueToken('s1');
  assert.ok((await verifyToken('s1', t))?.length > 10);
  assert.equal(await verifyToken('s2', t), null);
  assert.equal(await verifyToken('s1', `${t}x`), null);
  assert.equal(await verifyToken('s1', 'v1.a.b.c'), null);
  assert.equal(await verifyToken('s1', ''), null);
  assert.equal(await verifyToken('s1', undefined), null);
});
