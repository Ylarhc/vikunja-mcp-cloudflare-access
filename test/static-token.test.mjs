import assert from 'node:assert/strict';
import test from 'node:test';
import { loadConfig } from '../src/config.js';
import { StaticTokenValidator } from '../src/static-token.js';

const token = 'a'.repeat(40);

test('static token validator accepts only the exact bearer token', async () => {
  const v = new StaticTokenValidator({ token, email: 'OWNER@example.test' });
  assert.equal(v.header, 'Authorization');
  assert.deepEqual(await v.validate(`Bearer ${token}`), { email: 'owner@example.test' });
  assert.deepEqual(await v.validate(`bearer ${token}`), { email: 'owner@example.test' });
  for (const bad of [undefined, '', token, `Bearer ${token}x`, `Basic ${token}`, 'Bearer short']) {
    await assert.rejects(v.validate(bad), { name: 'Error' });
  }
});

test('bearer mode drops the Cloudflare requirements but keeps the rest', () => {
  const base = { VIKUNJA_BASE_URL: 'http://vikunja:3456', VIKUNJA_MCP_API_TOKEN: 't', VIKUNJA_ALLOWED_PROJECT_IDS: '1' };
  const config = loadConfig({ ...base, MCP_BEARER_TOKEN: token, MCP_BEARER_EMAIL: 'owner@example.test' });
  assert.equal(config.bearerToken, token);
  assert.equal(config.bearerEmail, 'owner@example.test');
  assert.throws(() => loadConfig({ ...base, MCP_BEARER_TOKEN: token }), /MCP_BEARER_EMAIL/);
  assert.throws(() => loadConfig({ ...base, MCP_BEARER_TOKEN: 'short', MCP_BEARER_EMAIL: 'owner@example.test' }), /32 characters/);
  assert.throws(() => loadConfig(base), /CF_ACCESS_ISSUER/);
});
