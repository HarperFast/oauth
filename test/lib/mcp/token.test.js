/**
 * Tests for the MCP token endpoint (handleToken): authorization_code exchange,
 * PKCE verification, single-use consume, client authentication (all methods),
 * and refresh-token rotation / replay revocation.
 */

import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { logger as harperMockLogger } from 'harper';
import { handleToken, parseBasicAuth, _resetGrantRateLimiter } from '../../../dist/lib/mcp/token.js';
import { handleMCPPost } from '../../../dist/lib/mcp/index.js';
import { MAX_ASSERTION_LENGTH } from '../../../dist/lib/mcp/clientAssertion.js';
import { resetMCPAssertionJtisTableCache } from '../../../dist/lib/mcp/assertionJtiStore.js';
import { resetMCPAuthCodesTableCache } from '../../../dist/lib/mcp/authCodeStore.js';
import { _clearCimdCache, _setDnsLookup, _setFetch } from '../../../dist/lib/mcp/cimd.js';
import { resetMCPClientsTableCache } from '../../../dist/lib/mcp/clientStore.js';
import { resetMCPKeysTableCache, SIGNING_KEY_ID } from '../../../dist/lib/mcp/keyStore.js';
import {
	resetMCPRefreshFamiliesTableCache,
	makeRefreshToken,
	isProvenancedFamilyId,
	FAMILY_ID_PREFIX,
} from '../../../dist/lib/mcp/refreshTokenStore.js';
import { verifyAccessToken } from '../../../dist/lib/mcp/tokenIssuer.js';
import { normalizeMcpSecurityConfig } from '../../../dist/lib/config.js';

function asTrackedObject(plain) {
	return new Proxy(plain, {
		ownKeys() {
			return [];
		},
		getOwnPropertyDescriptor() {
			return undefined;
		},
	});
}

function makeTable(map, pkField) {
	return {
		get: async (id) => {
			const raw = map.get(id);
			return raw ? asTrackedObject(raw) : null;
		},
		put: async (rec) => {
			map.set(rec[pkField], rec);
		},
		// Harper's partial update: only the given fields, on top of the stored record.
		patch: async (id, update) => {
			const next = { ...map.get(id) };
			for (const [name, value] of Object.entries(update)) {
				next[name] = value?.__op__ === 'add' ? (Number(next[name]) || 0) + value.value : value;
			}
			map.set(id, next);
		},
		delete: async (id) => {
			map.delete(id);
		},
		search: async function* () {
			for (const rec of map.values()) {
				yield asTrackedObject(rec);
			}
		},
	};
}

const keypair = generateKeyPairSync('rsa', {
	modulusLength: 2048,
	publicKeyEncoding: { type: 'spki', format: 'pem' },
	privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const CODE_VERIFIER = randomBytes(32).toString('base64url'); // 43 chars, valid
const CODE_CHALLENGE = createHash('sha256').update(CODE_VERIFIER).digest('base64url');

const RESOURCE = 'https://app.example.com/mcp';
const ISSUER = 'https://as.example.com';
const REDIRECT = 'https://mcp.example.com/cb';
const CONF_SECRET = 's3cret-value-xyz-0123456789';

const mcpConfig = {
	enabled: true,
	issuer: ISSUER,
	resource: RESOURCE,
	accessTokenTtl: 3600,
	refreshTokenTtl: 86400,
};

function basicHeader(clientId, secret) {
	return { authorization: `Basic ${Buffer.from(`${clientId}:${secret}`).toString('base64')}` };
}

describe('parseBasicAuth (RFC 6749 §2.3.1 form-encoding)', () => {
	const basic = (raw) => `Basic ${Buffer.from(raw).toString('base64')}`;

	it('form-decodes a URL-shaped CIMD client_id presented with an empty secret', () => {
		// A compliant CIMD client sends its HTTPS client_id form-urlencoded, empty
		// secret. Must decode back to the real URL, not be looked up as `%3A%2F…`.
		const r = parseBasicAuth(basic('https%3A%2F%2Fclient.example%2Fmetadata:'));
		assert.deepEqual(r, { clientId: 'https://client.example/metadata', clientSecret: '' });
	});

	it('form-decodes both fields (percent + plus)', () => {
		const r = parseBasicAuth(basic('a%2Bb:p%20q+r'));
		assert.deepEqual(r, { clientId: 'a+b', clientSecret: 'p q r' });
	});

	it('leaves opaque ids/secrets (no %/+) unchanged', () => {
		const r = parseBasicAuth(basic('conf-1:s3cret-value-xyz-0123456789'));
		assert.deepEqual(r, { clientId: 'conf-1', clientSecret: 's3cret-value-xyz-0123456789' });
	});

	it('rejects malformed percent-encoding rather than looking up a corrupt id', () => {
		assert.equal(parseBasicAuth(basic('bad%zz:secret')), null);
		assert.equal(parseBasicAuth(basic('id:bad%')), null);
	});

	it('returns null for a non-Basic scheme or a missing separator', () => {
		assert.equal(parseBasicAuth('Bearer x'), null);
		assert.equal(parseBasicAuth(basic('no-colon-here')), null);
		assert.equal(parseBasicAuth(undefined), null);
	});
});

describe('handleToken', () => {
	let originalDatabases;
	let clients;
	let codes;
	let families;
	let keys;

	before(() => {
		originalDatabases = global.databases;
	});
	after(() => {
		global.databases = originalDatabases;
	});

	beforeEach(() => {
		resetMCPClientsTableCache();
		resetMCPAuthCodesTableCache();
		resetMCPRefreshFamiliesTableCache();
		resetMCPKeysTableCache();

		clients = new Map();
		codes = new Map();
		families = new Map();
		keys = new Map();

		// Seed signing key so no per-test generation is needed.
		keys.set(SIGNING_KEY_ID, {
			kid: SIGNING_KEY_ID,
			alg: 'RS256',
			public_key_pem: keypair.publicKey,
			private_key_pem: keypair.privateKey,
			created_at: 1700000000,
		});
		// A public client (PKCE only) and a confidential client (basic auth).
		clients.set('public-1', {
			client_id: 'public-1',
			token_endpoint_auth_method: 'none',
			redirect_uris: JSON.stringify([REDIRECT]),
			client_id_issued_at: 1700000000,
		});
		clients.set('conf-1', {
			client_id: 'conf-1',
			client_secret: CONF_SECRET,
			token_endpoint_auth_method: 'client_secret_basic',
			redirect_uris: JSON.stringify([REDIRECT]),
			client_id_issued_at: 1700000000,
		});

		global.databases = {
			oauth: {
				harper_oauth_mcp_clients: makeTable(clients, 'client_id'),
				mcp_auth_codes: makeTable(codes, 'code'),
				mcp_refresh_families: makeTable(families, 'family_id'),
				harper_oauth_mcp_keys: makeTable(keys, 'kid'),
			},
		};
	});

	// Codes carry the client-authentication binding captured at authorize: the
	// method each fixture client is registered with.
	const BOUND_METHOD = { 'conf-1': 'client_secret_basic', 'post-1': 'client_secret_post' };

	function seedCode(code, overrides = {}) {
		const clientId = overrides.client_id ?? 'public-1';
		codes.set(code, {
			code,
			client_id: 'public-1',
			user: 'alice@example.com',
			resource: RESOURCE,
			code_challenge: CODE_CHALLENGE,
			code_challenge_method: 'S256',
			redirect_uri: REDIRECT,
			scope: 'mcp:read',
			created_at: 1700000000,
			client_auth_method: BOUND_METHOD[clientId] ?? 'none',
			...overrides,
		});
	}

	function codeGrantBody(code, overrides = {}) {
		return {
			grant_type: 'authorization_code',
			code,
			code_verifier: CODE_VERIFIER,
			redirect_uri: REDIRECT,
			client_id: 'public-1',
			...overrides,
		};
	}

	// ---- grant_type dispatch ----

	it('rejects an unsupported grant_type', async () => {
		const res = await handleToken({ headers: {} }, { grant_type: 'password' }, mcpConfig);
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'unsupported_grant_type');
	});

	it('rejects a missing grant_type', async () => {
		const res = await handleToken({ headers: {} }, {}, mcpConfig);
		assert.equal(res.body.error, 'unsupported_grant_type');
	});

	// ---- authorization_code happy path ----

	it('exchanges an authorization code for an audience-bound JWT + refresh token', async () => {
		seedCode('code-1');
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(res.status, 200);
		assert.equal(res.body.token_type, 'Bearer');
		assert.equal(res.body.expires_in, 3600);
		assert.equal(res.body.scope, 'mcp:read');
		assert.ok(res.body.access_token);
		assert.ok(res.body.refresh_token);

		const claims = verifyAccessToken(res.body.access_token, keypair.publicKey, { audience: RESOURCE, issuer: ISSUER });
		assert.equal(claims.sub, 'alice@example.com');
		assert.equal(claims.client_id, 'public-1');
		assert.equal(claims.scope, 'mcp:read');

		assert.equal(codes.has('code-1'), false, 'code consumed (single-use)');
		assert.equal(families.size, 1, 'refresh family persisted');
		const [minted] = families.values();
		assert.ok(isProvenancedFamilyId(minted.family_id), 'newly-minted family id carries the provenance prefix (#229)');
	});

	it('sets no-store cache headers on a successful token response (RFC 6749 §5.1)', async () => {
		seedCode('code-1');
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(res.headers['Cache-Control'], 'no-store');
		assert.equal(res.headers['Pragma'], 'no-cache');
	});

	it('sets no-store cache headers on an error token response (RFC 6749 §5.1)', async () => {
		const res = await handleToken({ headers: {} }, { grant_type: 'password' }, mcpConfig);
		assert.equal(res.status, 400);
		assert.equal(res.headers['Cache-Control'], 'no-store');
		assert.equal(res.headers['Pragma'], 'no-cache');
	});

	it('coerces string TTLs (from ${ENV}/quoted YAML) to numeric seconds', async () => {
		seedCode('code-1');
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			{ ...mcpConfig, accessTokenTtl: '3600', refreshTokenTtl: '86400' }
		);
		assert.equal(res.body.expires_in, 3600);
		const claims = verifyAccessToken(res.body.access_token, keypair.publicKey, { audience: RESOURCE, issuer: ISSUER });
		assert.equal(claims.exp - claims.iat, 3600, 'JWT lifetime is 3600 seconds, not 3600 ms');
	});

	it('omits the refresh token when the client did not register the refresh_token grant', async () => {
		clients.set('noref-1', {
			client_id: 'noref-1',
			token_endpoint_auth_method: 'none',
			grant_types: JSON.stringify(['authorization_code']),
			redirect_uris: JSON.stringify([REDIRECT]),
			client_id_issued_at: 1700000000,
		});
		seedCode('code-1', { client_id: 'noref-1' });
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'noref-1',
			},
			mcpConfig
		);
		assert.equal(res.status, 200);
		assert.ok(res.body.access_token);
		assert.equal(res.body.refresh_token, undefined, 'no refresh token issued');
		assert.equal(families.size, 0, 'no refresh family persisted');
	});

	// ---- offline_access opt-in (SEP-2207) ----

	it('withholds the refresh token when refreshTokenRequiresOfflineAccess is set and the scope lacks offline_access', async () => {
		seedCode('code-1'); // scope: 'mcp:read'
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			{ ...mcpConfig, refreshTokenRequiresOfflineAccess: true }
		);
		assert.equal(res.status, 200);
		assert.ok(res.body.access_token);
		assert.equal(res.body.refresh_token, undefined, 'no refresh token without the offline_access opt-in');
		assert.equal(families.size, 0, 'no refresh family persisted');
	});

	it('issues the refresh token when refreshTokenRequiresOfflineAccess is set and the scope carries offline_access', async () => {
		seedCode('code-1', { scope: 'mcp:read offline_access' });
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			{ ...mcpConfig, refreshTokenRequiresOfflineAccess: true }
		);
		assert.equal(res.status, 200);
		assert.ok(res.body.refresh_token, 'offline_access opt-in honored');
		assert.equal(res.body.scope, 'mcp:read offline_access', 'granted scope echoed back');
		assert.equal(families.size, 1, 'refresh family persisted');
	});

	it('an unresolved "${FLAG}" placeholder on an active gate throws at config-normalization time (#207)', () => {
		// The startup path always runs normalizeMcpSecurityConfig before any
		// handler sees the config; this pins the composed behavior — with mcp
		// enabled, a truthy-but-unresolved placeholder on a security gate fails
		// closed (throws) rather than silently guessing the documented default,
		// so handleToken never sees an ambiguous value either way.
		const cfg = { ...mcpConfig, refreshTokenRequiresOfflineAccess: '${FLAG}' };
		assert.throws(
			() => normalizeMcpSecurityConfig(cfg),
			/mcp\.refreshTokenRequiresOfflineAccess.*unresolved env placeholder.*FLAG/s
		);
	});

	it('still gates on grant_types even when offline_access is requested', async () => {
		clients.set('noref-1', {
			client_id: 'noref-1',
			token_endpoint_auth_method: 'none',
			grant_types: JSON.stringify(['authorization_code']),
			redirect_uris: JSON.stringify([REDIRECT]),
			client_id_issued_at: 1700000000,
		});
		seedCode('code-1', { client_id: 'noref-1', scope: 'offline_access' });
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'noref-1',
			},
			{ ...mcpConfig, refreshTokenRequiresOfflineAccess: true }
		);
		assert.equal(res.status, 200);
		assert.equal(res.body.refresh_token, undefined, 'grant_types gate still applies');
	});

	// ---- authorization_code rejection branches ----

	it('accepts a recorded resource on code exchange, including an array of matching values', async () => {
		for (const [code, resource] of [
			['code-single', RESOURCE],
			['code-array', [RESOURCE, RESOURCE]],
		]) {
			seedCode(code);
			const res = await handleToken({ headers: {} }, codeGrantBody(code, { resource }), mcpConfig);
			assert.equal(res.status, 200);
			assert.ok(res.body.access_token);
		}
	});

	it('rejects unauthorized code resources without consuming the code', async () => {
		for (const [code, resource] of [
			['code-single', `${RESOURCE}/other`],
			['code-array', [RESOURCE, `${RESOURCE}/other`]],
		]) {
			seedCode(code);
			const bad = await handleToken({ headers: {} }, codeGrantBody(code, { resource }), mcpConfig);
			assert.equal(bad.status, 400);
			assert.equal(bad.body.error, 'invalid_target');
			assert.ok(codes.has(code), 'code remains redeemable');
			const retry = await handleToken({ headers: {} }, codeGrantBody(code, { resource: RESOURCE }), mcpConfig);
			assert.equal(retry.status, 200);
		}
	});

	it('rejects a code resource that matches its record but not the current configuration', async () => {
		seedCode('code-drift');
		const res = await handleToken({ headers: {} }, codeGrantBody('code-drift', { resource: RESOURCE }), {
			...mcpConfig,
			resource: `${RESOURCE}/new`,
		});
		assert.equal(res.body.error, 'invalid_grant');
		assert.ok(codes.has('code-drift'));
	});

	it('keeps the prior signing error for a code record with no resource', async () => {
		for (const [code, extra] of [
			['code-old-absent', {}],
			['code-old-present', { resource: `${RESOURCE}/other` }],
		]) {
			seedCode(code);
			delete codes.get(code).resource;
			const res = await handleToken({ headers: {} }, codeGrantBody(code, extra), mcpConfig);
			assert.equal(res.status, 500);
			assert.equal(res.body.error, 'server_error');
		}
	});

	it('rejects when code, code_verifier, or redirect_uri is missing', async () => {
		seedCode('code-1');
		const res = await handleToken(
			{ headers: {} },
			{ grant_type: 'authorization_code', code: 'code-1', client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'invalid_request');
	});

	it('rejects a malformed code_verifier (RFC 7636 syntax)', async () => {
		seedCode('code-1');
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: 'too-short',
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_grant');
		assert.match(res.body.error_description, /code_verifier/);
	});

	it('rejects an unknown/expired authorization code', async () => {
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'nope',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_grant');
	});

	it('rejects a code issued to a different client', async () => {
		seedCode('code-1', { client_id: 'someone-else' });
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_grant');
		assert.equal(codes.has('code-1'), true, 'code NOT consumed on rejection');
	});

	it('rejects a mismatched redirect_uri', async () => {
		seedCode('code-1');
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: 'https://evil.example.com/cb',
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_grant');
	});

	it('rejects a failed PKCE verification', async () => {
		seedCode('code-1');
		const wrongVerifier = randomBytes(32).toString('base64url');
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: wrongVerifier,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_grant');
		assert.match(res.body.error_description, /PKCE/);
		assert.equal(codes.has('code-1'), true, 'code NOT consumed when PKCE fails');
	});

	it('returns server_error and does not issue if the code consume fails', async () => {
		seedCode('code-1');
		global.databases.oauth.mcp_auth_codes.delete = async () => {
			throw new Error('delete failed');
		};
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(res.status, 500);
		assert.equal(res.body.error, 'server_error');
		assert.equal(families.size, 0, 'no token issued when consume fails');
	});

	// ---- client authentication ----

	it('rejects an unknown client', async () => {
		seedCode('code-1');
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'ghost',
			},
			mcpConfig
		);
		assert.equal(res.status, 401);
		assert.equal(res.body.error, 'invalid_client');
	});

	it('rejects a public client that presents a secret', async () => {
		seedCode('code-1');
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
				client_secret: 'unexpected',
			},
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_client');
	});

	it('authenticates a confidential client via client_secret_basic', async () => {
		seedCode('code-1', { client_id: 'conf-1' });
		const res = await handleToken(
			{ headers: basicHeader('conf-1', CONF_SECRET) },
			{ grant_type: 'authorization_code', code: 'code-1', code_verifier: CODE_VERIFIER, redirect_uri: REDIRECT },
			mcpConfig
		);
		assert.equal(res.status, 200);
		assert.ok(res.body.access_token);
	});

	it('authenticates client_secret_basic with a lowercase `basic` scheme (RFC 9110 case-insensitive)', async () => {
		seedCode('code-1', { client_id: 'conf-1' });
		const lower = { authorization: basicHeader('conf-1', CONF_SECRET).authorization.replace(/^Basic /, 'basic ') };
		const res = await handleToken(
			{ headers: lower },
			{ grant_type: 'authorization_code', code: 'code-1', code_verifier: CODE_VERIFIER, redirect_uri: REDIRECT },
			mcpConfig
		);
		assert.equal(res.status, 200);
		assert.ok(res.body.access_token);
	});

	it('rejects a confidential client with a wrong secret', async () => {
		seedCode('code-1', { client_id: 'conf-1' });
		const res = await handleToken(
			{ headers: basicHeader('conf-1', 'wrong-secret') },
			{ grant_type: 'authorization_code', code: 'code-1', code_verifier: CODE_VERIFIER, redirect_uri: REDIRECT },
			mcpConfig
		);
		assert.equal(res.status, 401);
		assert.equal(res.body.error, 'invalid_client');
	});

	it('rejects mixing Basic header with a body client_secret as invalid_request (RFC 6749 §5.2)', async () => {
		seedCode('code-1', { client_id: 'conf-1' });
		const res = await handleToken(
			{ headers: basicHeader('conf-1', CONF_SECRET) },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_secret: CONF_SECRET,
			},
			mcpConfig
		);
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'invalid_request');
		assert.match(res.body.error_description, /Multiple client authentication methods/);
	});

	it('authenticates client_secret_basic when headers use the Harper `.asObject` wrapper (runtime shape)', async () => {
		// Regression: the live runtime wraps headers behind `.asObject`, so
		// reading request.headers.authorization directly returns undefined and
		// confidential-basic auth would fail closed in production.
		seedCode('code-1', { client_id: 'conf-1' });
		const res = await handleToken(
			{ headers: { asObject: basicHeader('conf-1', CONF_SECRET) } },
			{ grant_type: 'authorization_code', code: 'code-1', code_verifier: CODE_VERIFIER, redirect_uri: REDIRECT },
			mcpConfig
		);
		assert.equal(res.status, 200);
		assert.ok(res.body.access_token);
	});

	it('tolerates a public client presenting an empty Basic secret (client_id only)', async () => {
		// `Authorization: Basic base64("<client_id>:")` carries only the client_id;
		// some clients always send it. An empty secret is not "presenting a secret",
		// so a public client must not be rejected for it.
		seedCode('code-1'); // public-1
		const res = await handleToken(
			{ headers: basicHeader('public-1', '') },
			{ grant_type: 'authorization_code', code: 'code-1', code_verifier: CODE_VERIFIER, redirect_uri: REDIRECT },
			mcpConfig
		);
		assert.equal(res.status, 200, 'empty Basic secret tolerated as no-secret for a public client');
		assert.ok(res.body.access_token);
	});

	it('still rejects a public client that presents a real (non-empty) Basic secret', async () => {
		seedCode('code-1'); // public-1
		const res = await handleToken(
			{ headers: basicHeader('public-1', 'unexpected-secret') },
			{ grant_type: 'authorization_code', code: 'code-1', code_verifier: CODE_VERIFIER, redirect_uri: REDIRECT },
			mcpConfig
		);
		assert.equal(res.status, 401);
		assert.equal(res.body.error, 'invalid_client');
	});

	it('authenticates a confidential client via client_secret_post (secret in body)', async () => {
		clients.set('post-1', {
			client_id: 'post-1',
			client_secret: CONF_SECRET,
			token_endpoint_auth_method: 'client_secret_post',
			redirect_uris: JSON.stringify([REDIRECT]),
			client_id_issued_at: 1700000000,
		});
		seedCode('code-1', { client_id: 'post-1' });
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'post-1',
				client_secret: CONF_SECRET,
			},
			mcpConfig
		);
		assert.equal(res.status, 200);
		assert.ok(res.body.access_token);
	});

	it('rejects a client_secret_post client that omits its secret', async () => {
		clients.set('post-1', {
			client_id: 'post-1',
			client_secret: CONF_SECRET,
			token_endpoint_auth_method: 'client_secret_post',
			redirect_uris: JSON.stringify([REDIRECT]),
			client_id_issued_at: 1700000000,
		});
		seedCode('code-1', { client_id: 'post-1' });
		const res = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'post-1',
			},
			mcpConfig
		);
		assert.equal(res.status, 401);
		assert.equal(res.body.error, 'invalid_client');
	});

	// ---- refresh_token rotation ----

	// `label` is prefixed with this version's provenance marker by default
	// (#229); pass an explicit `family_id` override for a pre-provenance
	// (bare-UUID-style) family.
	function seedFamily(label, overrides = {}) {
		const familyId = overrides.family_id ?? `${FAMILY_ID_PREFIX}${label}`;
		const { token, hash } = makeRefreshToken(familyId);
		families.set(familyId, {
			family_id: familyId,
			current_token_hash: hash,
			revoked: false,
			client_id: 'public-1',
			user: 'alice@example.com',
			resource: RESOURCE,
			scope: 'mcp:read',
			created_at: 1700000000,
			expires_at: Math.floor(Date.now() / 1000) + 86400,
			...overrides,
		});
		return token;
	}

	function refreshGrantBody(token, overrides = {}) {
		return { grant_type: 'refresh_token', refresh_token: token, client_id: 'public-1', ...overrides };
	}

	it('rotates a refresh token and issues a fresh access token', async () => {
		const token = seedFamily('fam-1');
		const res = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: token, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(res.status, 200);
		assert.ok(res.body.access_token);
		assert.notEqual(res.body.refresh_token, token, 'a new refresh token is issued');
		const claims = verifyAccessToken(res.body.access_token, keypair.publicKey, { audience: RESOURCE, issuer: ISSUER });
		assert.equal(claims.sub, 'alice@example.com');
	});

	it('accepts a recorded resource on refresh, including an array of matching values', async () => {
		for (const [label, resource] of [
			['single', RESOURCE],
			['array', [RESOURCE, RESOURCE]],
		]) {
			const token = seedFamily(label);
			const res = await handleToken({ headers: {} }, refreshGrantBody(token, { resource }), mcpConfig);
			assert.equal(res.status, 200);
			assert.ok(res.body.access_token);
		}
	});

	it('rejects unauthorized refresh resources without rotating the family', async () => {
		for (const [label, resource] of [
			['single', `${RESOURCE}/other`],
			['array', [RESOURCE, `${RESOURCE}/other`]],
		]) {
			const token = seedFamily(label);
			const before = families.get(`${FAMILY_ID_PREFIX}${label}`).current_token_hash;
			const bad = await handleToken({ headers: {} }, refreshGrantBody(token, { resource }), mcpConfig);
			assert.equal(bad.status, 400);
			assert.equal(bad.body.error, 'invalid_target');
			assert.equal(families.get(`${FAMILY_ID_PREFIX}${label}`).current_token_hash, before);
			const retry = await handleToken({ headers: {} }, refreshGrantBody(token, { resource: RESOURCE }), mcpConfig);
			assert.equal(retry.status, 200);
		}
	});

	it('rejects a refresh resource that matches its family but not the current configuration', async () => {
		const token = seedFamily('drift');
		const res = await handleToken({ headers: {} }, refreshGrantBody(token, { resource: RESOURCE }), {
			...mcpConfig,
			resource: `${RESOURCE}/new`,
		});
		assert.equal(res.body.error, 'invalid_grant');
		const retry = await handleToken({ headers: {} }, refreshGrantBody(token, { resource: RESOURCE }), mcpConfig);
		assert.equal(retry.status, 200, 'the refused request did not rotate the family');
	});

	it('keeps the prior signing error for a refresh family with no resource', async () => {
		for (const [label, extra] of [
			['old-absent', {}],
			['old-present', { resource: `${RESOURCE}/other` }],
		]) {
			const token = seedFamily(label);
			delete families.get(`${FAMILY_ID_PREFIX}${label}`).resource;
			const res = await handleToken({ headers: {} }, refreshGrantBody(token, extra), mcpConfig);
			assert.equal(res.status, 500);
			assert.equal(res.body.error, 'server_error');
		}
	});

	describe('additional protected resources', () => {
		const APP = 'https://app.example.com/app';
		const appConfig = (clientIds = ['public-1']) => ({
			...mcpConfig,
			additionalResources: [{ resource: APP, clientIds }],
		});

		it('issues an access token whose aud is the additional resource a listed client authorized', async () => {
			seedCode('app-code', { resource: APP });
			const res = await handleToken({ headers: {} }, codeGrantBody('app-code', { resource: APP }), appConfig());
			assert.equal(res.status, 200, JSON.stringify(res.body));
			const claims = verifyAccessToken(res.body.access_token, keypair.publicKey, { audience: APP, issuer: ISSUER });
			assert.equal(claims.aud, APP);
		});

		it('refuses a code for a client the resource no longer lists, without consuming it', async () => {
			seedCode('app-delisted', { resource: APP });
			for (const extra of [{}, { resource: APP }, { resource: RESOURCE }, { resource: [APP, RESOURCE] }]) {
				const res = await handleToken(
					{ headers: {} },
					codeGrantBody('app-delisted', extra),
					appConfig(['someone-else'])
				);
				assert.equal(res.status, 400);
				assert.equal(res.body.error, 'invalid_grant', JSON.stringify(extra));
				assert.ok(codes.has('app-delisted'));
			}
		});

		it('refuses a code whose resource is no longer configured, without consuming it', async () => {
			for (const [code, stored] of [
				['gone-app', APP],
				['gone-default', 'https://old.example.com/mcp'],
			]) {
				seedCode(code, { resource: stored });
				for (const extra of [{}, { resource: stored }, { resource: RESOURCE }, { resource: [stored, RESOURCE] }]) {
					const res = await handleToken({ headers: {} }, codeGrantBody(code, extra), mcpConfig);
					assert.equal(res.status, 400);
					assert.equal(res.body.error, 'invalid_grant', `${code} ${JSON.stringify(extra)}`);
					assert.ok(codes.has(code));
				}
			}
		});

		it('refuses to mix resources on code exchange', async () => {
			seedCode('mix-app', { resource: APP });
			seedCode('mix-default');
			for (const [code, resource] of [
				['mix-app', RESOURCE],
				['mix-default', APP],
				['mix-app', [APP, RESOURCE]],
			]) {
				const res = await handleToken({ headers: {} }, codeGrantBody(code, { resource }), appConfig());
				assert.equal(res.body.error, 'invalid_target');
				assert.ok(codes.has(code));
			}
		});

		it('rotates a family bound to an additional resource and keeps it bound', async () => {
			const token = seedFamily('app-fam', { resource: APP });
			const res = await handleToken({ headers: {} }, refreshGrantBody(token, { resource: APP }), appConfig());
			assert.equal(res.status, 200, JSON.stringify(res.body));
			verifyAccessToken(res.body.access_token, keypair.publicKey, { audience: APP, issuer: ISSUER });
			const mixed = await handleToken(
				{ headers: {} },
				refreshGrantBody(res.body.refresh_token, { resource: RESOURCE }),
				appConfig()
			);
			assert.equal(mixed.body.error, 'invalid_target');
		});

		it('refuses to refresh for a delisted client or a removed resource, without rotating', async () => {
			for (const [label, config] of [
				['delisted', appConfig(['someone-else'])],
				['removed', mcpConfig],
			]) {
				const token = seedFamily(label, { resource: APP });
				const familyId = `${FAMILY_ID_PREFIX}${label}`;
				const hashBefore = families.get(familyId).current_token_hash;
				for (const extra of [{}, { resource: APP }, { resource: RESOURCE }, { resource: [APP, RESOURCE] }]) {
					const res = await handleToken({ headers: {} }, refreshGrantBody(token, extra), config);
					assert.equal(res.status, 400);
					assert.equal(res.body.error, 'invalid_grant', `${label} ${JSON.stringify(extra)}`);
				}
				assert.equal(families.get(familyId).current_token_hash, hashBefore);
				assert.equal(families.get(familyId).revoked, false);
				const retry = await handleToken({ headers: {} }, refreshGrantBody(token), appConfig());
				assert.equal(retry.status, 200, 'the family works again once its client is listed');
			}
		});

		it('reads the live config when it consumes a code', async () => {
			seedCode('live-code', { resource: APP });
			for (const live of [mcpConfig, appConfig(['someone-else']), { ...appConfig(), enabled: false }, undefined]) {
				const res = await handleToken(
					{ headers: {} },
					codeGrantBody('live-code'),
					appConfig(),
					undefined,
					undefined,
					() => live
				);
				assert.equal(res.body.error, 'invalid_grant', JSON.stringify(live?.additionalResources));
				assert.ok(codes.has('live-code'));
			}
			const ok = await handleToken({ headers: {} }, codeGrantBody('live-code'), mcpConfig, undefined, undefined, () =>
				appConfig()
			);
			assert.equal(ok.status, 200, JSON.stringify(ok.body));
		});

		it('re-reads the live config after the signing key loads, before signing or saving a code exchange', async () => {
			const keysTable = makeTable(keys, 'kid');
			let live;
			let reload;
			global.databases.oauth.harper_oauth_mcp_keys = {
				...keysTable,
				search: async function* (query) {
					live = reload;
					yield* keysTable.search(query);
				},
			};
			const exchange = async (code) => {
				resetMCPKeysTableCache();
				seedCode(code, { resource: APP });
				live = appConfig();
				return handleToken({ headers: {} }, codeGrantBody(code), appConfig(), undefined, undefined, () => live);
			};

			reload = appConfig();
			const ok = await exchange('steady-code');
			assert.equal(ok.status, 200, JSON.stringify(ok.body));
			assert.ok(ok.body.refresh_token);
			const familiesBefore = families.size;

			reload = appConfig(['someone-else']);
			const res = await exchange('reload-code');
			assert.equal(res.body.error, 'invalid_grant', JSON.stringify(res.body));
			assert.equal(res.body.access_token, undefined);
			assert.equal(families.size, familiesBefore, 'no refresh family saved');
		});

		it('re-reads the live config after the signing key loads, before rotating a family', async () => {
			const token = seedFamily('live-fam', { resource: APP });
			const familyId = `${FAMILY_ID_PREFIX}live-fam`;
			const hashBefore = families.get(familyId).current_token_hash;
			const reads = [appConfig(), appConfig(['someone-else'])];
			let read = 0;
			const res = await handleToken(
				{ headers: {} },
				refreshGrantBody(token),
				appConfig(),
				undefined,
				undefined,
				() => reads[Math.min(read++, reads.length - 1)]
			);
			assert.equal(read, 2);
			assert.equal(res.body.error, 'invalid_grant');
			assert.equal(families.get(familyId).current_token_hash, hashBefore);
			const retry = await handleToken({ headers: {} }, refreshGrantBody(token), appConfig());
			assert.equal(retry.status, 200, 'the refused request did not rotate the family');
		});

		it('passes the live config from the token route', async () => {
			seedCode('route-code', { resource: APP });
			const res = await handleMCPPost(
				'token',
				{ headers: {} },
				codeGrantBody('route-code'),
				appConfig(),
				{},
				undefined,
				undefined,
				() => mcpConfig
			);
			assert.equal(res.body.error, 'invalid_grant');
			assert.ok(codes.has('route-code'));
		});

		it('leaves the default resource open to every client', async () => {
			seedCode('default-open');
			const res = await handleToken({ headers: {} }, codeGrantBody('default-open'), appConfig(['someone-else']));
			assert.equal(res.status, 200);
			verifyAccessToken(res.body.access_token, keypair.publicKey, { audience: RESOURCE, issuer: ISSUER });
		});
	});

	it('detects replay of a superseded refresh token and revokes the family', async () => {
		const oldToken = seedFamily('fam-1');
		const rotated = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: oldToken, client_id: 'public-1' },
			mcpConfig
		);
		const newToken = rotated.body.refresh_token;

		// Replay the OLD token → invalid_grant + family revoked.
		const replay = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: oldToken, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(replay.body.error, 'invalid_grant');
		assert.equal(families.get(`${FAMILY_ID_PREFIX}fam-1`).revoked, true, 'family revoked on replay');

		// The legitimate (rotated) token is now dead too — whole family is revoked.
		const afterRevoke = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: newToken, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(afterRevoke.body.error, 'invalid_grant');
	});

	it('keeps a revocation committed while a concurrent refresh is rotating the family', async () => {
		const oldToken = seedFamily('fam-1');
		const rotated = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: oldToken, client_id: 'public-1' },
			mcpConfig
		);
		const currentToken = rotated.body.refresh_token;
		const familyId = `${FAMILY_ID_PREFIX}fam-1`;
		const table = global.databases.oauth.mcp_refresh_families;
		const realGet = table.get;
		let replay;
		// Request A reads the family; before A writes, request B presents the
		// superseded token and its revocation commits.
		table.get = async (id) => {
			const snapshot = await realGet(id);
			table.get = realGet;
			replay = await handleToken(
				{ headers: {} },
				{ grant_type: 'refresh_token', refresh_token: oldToken, client_id: 'public-1' },
				mcpConfig
			);
			return snapshot;
		};
		const raced = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: currentToken, client_id: 'public-1' },
			mcpConfig
		);
		assert.match(replay.body.error_description, /superseded; family revoked/);
		assert.equal(raced.status, 200, 'A had read the family before the revocation');
		assert.equal(families.get(familyId).revoked, true, "A's rotation does not undo B's revocation");
		const next = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: raced.body.refresh_token, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(next.body.error, 'invalid_grant', 'the token A received refreshes nothing');
	});

	it('still rejects a replayed token when persisting the revocation fails', async () => {
		const oldToken = seedFamily('fam-1');
		const rotated = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: oldToken, client_id: 'public-1' },
			mcpConfig
		); // rotate, superseding oldToken
		assert.equal(rotated.status, 200);
		const familyId = `${FAMILY_ID_PREFIX}fam-1`;
		const hashBefore = families.get(familyId).current_token_hash;
		const realPatch = global.databases.oauth.mcp_refresh_families.patch;
		// A write failure during revocation must not turn the rejection into a 500.
		global.databases.oauth.mcp_refresh_families.patch = async () => {
			throw new Error(`write failed ${'x'.repeat(500)}`);
		};
		const lines = [];
		const capture = (...args) => lines.push(args.join(' '));
		const logger = { error: capture, warn: capture, info: capture, debug: capture };
		const res = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: oldToken, client_id: 'public-1' },
			mcpConfig,
			undefined,
			logger
		);
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'invalid_grant', 'replay rejected even though revoke persist failed');
		assert.equal(res.body.access_token, undefined, 'nothing issued');
		assert.equal(res.body.refresh_token, undefined, 'nothing issued');
		assert.doesNotMatch(res.body.error_description, /revoked/, 'the response claims no revocation');
		assert.equal(families.get(familyId).revoked, false, 'the store still holds the live family');
		assert.equal(families.get(familyId).current_token_hash, hashBefore, 'no rotation');
		// Every captured line, the store's own write-error line included.
		assert.ok(!lines.some((l) => /revoked family/.test(l)), 'no line claims the revocation');
		assert.ok(!lines.some((l) => l.includes(oldToken)), 'no line carries the presented token');
		assert.deepEqual(
			lines.filter((l) => l.startsWith('MCP token:')),
			[
				`MCP token: refresh replay detected for family ${familyId}, but its revocation could not be persisted; the request was refused with invalid_grant and the family stays live`,
			],
			'the handler logs one line with the family id and without the error text'
		);

		// Once the store accepts writes, the same presentation revokes the family.
		global.databases.oauth.mcp_refresh_families.patch = realPatch;
		const retried = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: oldToken, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(retried.status, 400);
		assert.equal(retried.body.error, 'invalid_grant');
		assert.match(retried.body.error_description, /superseded; family revoked/);
		assert.equal(families.get(familyId).revoked, true);
	});

	it('rejects a refresh token presented by a different client', async () => {
		const token = seedFamily('fam-1'); // bound to public-1
		const res = await handleToken(
			{ headers: basicHeader('conf-1', CONF_SECRET) },
			{ grant_type: 'refresh_token', refresh_token: token },
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_grant');
	});

	it('rejects an expired refresh family', async () => {
		const token = seedFamily('fam-1', { expires_at: Math.floor(Date.now() / 1000) - 1 });
		const res = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: token, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_grant');
	});

	it('rejects the refresh grant for a client that did not register it', async () => {
		clients.set('noref-1', {
			client_id: 'noref-1',
			token_endpoint_auth_method: 'none',
			grant_types: JSON.stringify(['authorization_code']),
			redirect_uris: JSON.stringify([REDIRECT]),
			client_id_issued_at: 1700000000,
		});
		const token = seedFamily('fam-1', { client_id: 'noref-1' });
		const res = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: token, client_id: 'noref-1' },
			mcpConfig
		);
		assert.equal(res.body.error, 'unauthorized_client');
	});

	it('does not rotate the family when token signing fails (old token survives for retry)', async () => {
		const token = seedFamily('fam-1');
		const before = families.get(`${FAMILY_ID_PREFIX}fam-1`).current_token_hash;
		// Corrupt the signing key so signAccessToken throws — this happens before
		// the rotation is persisted, so the family must be left intact. The throw
		// is caught by handleToken's top-level guard and surfaced as a structured
		// server_error (RFC 6749 §5.2), not propagated to the framework.
		keys.set(SIGNING_KEY_ID, { ...keys.get(SIGNING_KEY_ID), private_key_pem: 'not-a-valid-pem' });
		const res = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: token, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(res.status, 500, 'signing failure → structured server_error, not a propagated throw');
		assert.equal(res.body.error, 'server_error');
		assert.equal(
			families.get(`${FAMILY_ID_PREFIX}fam-1`).current_token_hash,
			before,
			'family not rotated when signing fails'
		);
	});

	it('rejects a malformed refresh token', async () => {
		const res = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: 'garbage', client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(res.body.error, 'invalid_grant');
	});

	// ---- #229: pre-provenance (bare-UUID family_id) rejection ----

	function withAuditSpy(fn) {
		const infoCalls = [];
		const originalInfo = harperMockLogger.info;
		harperMockLogger.info = (...args) => infoCalls.push(args);
		return fn(infoCalls).finally(() => {
			harperMockLogger.info = originalInfo;
		});
	}

	it('retires a legacy (bare randomUUID family_id) family on refresh, persists revoked, and emits the retired audit event', () =>
		withAuditSpy(async (infoCalls) => {
			const legacyFamilyId = randomUUID();
			const token = seedFamily('fam-legacy', { family_id: legacyFamilyId });
			const res = await handleToken(
				{ headers: {} },
				{ grant_type: 'refresh_token', refresh_token: token, client_id: 'public-1' },
				mcpConfig
			);

			assert.equal(res.status, 400);
			assert.equal(res.body.error, 'invalid_grant');
			assert.equal(families.get(legacyFamilyId).revoked, true, 'legacy family is retired on refresh');

			const auditLog = infoCalls.find((args) => args[0]?.includes('oauth.mcp.token.retired'));
			assert.ok(auditLog, 'retired audit event was emitted');
			const parsed = JSON.parse(auditLog[0].replace(/^MCP audit: /, ''));
			assert.equal(parsed.event, 'oauth.mcp.token.retired');
			assert.equal(parsed.family_id, legacyFamilyId);
			assert.equal(parsed.reason, 'pre_provenance');
			assert.equal(parsed.client_id, 'public-1');
			assert.equal(parsed.sub, 'alice@example.com');
			assert.equal(parsed.aud, RESOURCE);
		}));

	it('rejects a legacy family presented with the wrong secret via the hash check, not retirement — and does not emit retired', () =>
		withAuditSpy(async (infoCalls) => {
			const legacyFamilyId = randomUUID();
			const token = seedFamily('fam-legacy-2', { family_id: legacyFamilyId });
			// Corrupt the stored hash so the presented token's secret no longer
			// matches — this must hit the hash-mismatch (replay) branch, which
			// runs BEFORE the provenance check, even though the family also
			// predates provenance.
			families.get(legacyFamilyId).current_token_hash = 'not-the-real-hash';
			const res = await handleToken(
				{ headers: {} },
				{ grant_type: 'refresh_token', refresh_token: token, client_id: 'public-1' },
				mcpConfig
			);

			assert.equal(res.body.error, 'invalid_grant');
			assert.equal(families.get(legacyFamilyId).revoked, true, 'family revoked via the hash-mismatch branch');
			const auditLog = infoCalls.find((args) => args[0]?.includes('oauth.mcp.token.retired'));
			assert.equal(auditLog, undefined, 'no retired event when a wrong secret is caught by the hash check first');
		}));

	it('does not emit the retired audit event when persisting the retirement fails, and leaves the family unrevoked', () =>
		withAuditSpy(async (infoCalls) => {
			const legacyFamilyId = randomUUID();
			const token = seedFamily('fam-legacy-3', { family_id: legacyFamilyId });
			const originalPatch = global.databases.oauth.mcp_refresh_families.patch;
			global.databases.oauth.mcp_refresh_families.patch = async () => {
				throw new Error('simulated storage failure');
			};
			try {
				const res = await handleToken(
					{ headers: {} },
					{ grant_type: 'refresh_token', refresh_token: token, client_id: 'public-1' },
					mcpConfig
				);
				assert.equal(res.status, 400);
				assert.equal(res.body.error, 'invalid_grant');
				assert.equal(
					families.get(legacyFamilyId).revoked,
					false,
					'family is unchanged in storage since the persist failed'
				);

				const auditLog = infoCalls.find((args) => args[0]?.includes('oauth.mcp.token.retired'));
				assert.equal(auditLog, undefined, 'no retired event when the retirement write did not persist');
			} finally {
				global.databases.oauth.mcp_refresh_families.patch = originalPatch;
			}
		}));

	it('does not retire a provenanced family (control case for the rejection above)', async () => {
		const token = seedFamily('fam-current');
		const res = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: token, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(res.status, 200);
		assert.equal(families.get(`${FAMILY_ID_PREFIX}fam-current`).revoked, false);
	});

	it('survives a second refresh on a rotated provenanced family (family_id keeps its prefix across rotation)', async () => {
		seedCode('code-1');
		const minted = await handleToken(
			{ headers: {} },
			{
				grant_type: 'authorization_code',
				code: 'code-1',
				code_verifier: CODE_VERIFIER,
				redirect_uri: REDIRECT,
				client_id: 'public-1',
			},
			mcpConfig
		);
		assert.equal(minted.status, 200);
		const [familyId] = families.keys();

		const first = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: minted.body.refresh_token, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(first.status, 200);
		assert.ok(
			isProvenancedFamilyId(families.get(familyId).family_id),
			'family_id still carries the prefix after the first rotation'
		);

		const second = await handleToken(
			{ headers: {} },
			{ grant_type: 'refresh_token', refresh_token: first.body.refresh_token, client_id: 'public-1' },
			mcpConfig
		);
		assert.equal(second.status, 200, 'second refresh on the rotated token succeeds');
		assert.ok(second.body.access_token);
		assert.ok(second.body.refresh_token);
		assert.ok(
			isProvenancedFamilyId(families.get(familyId).family_id),
			'family_id still carries the prefix after the second rotation'
		);
	});

	describe('grant_types enforcement at token endpoint (RFC 6749 §5.2)', () => {
		it('rejects authorization_code exchange when client has grant_types: []', async () => {
			clients.set('no-grants', {
				client_id: 'no-grants',
				token_endpoint_auth_method: 'none',
				grant_types: JSON.stringify([]),
				redirect_uris: JSON.stringify([REDIRECT]),
				client_id_issued_at: 1700000000,
			});
			seedCode('code-ng', { client_id: 'no-grants' });
			const res = await handleToken(
				{ headers: {} },
				{
					grant_type: 'authorization_code',
					code: 'code-ng',
					code_verifier: CODE_VERIFIER,
					redirect_uri: REDIRECT,
					client_id: 'no-grants',
				},
				mcpConfig
			);
			assert.equal(res.status, 400);
			assert.equal(res.body.error, 'unauthorized_client');
			assert.equal(codes.has('code-ng'), true, 'code not consumed on rejected grant');
		});

		it('rejects authorization_code exchange when client has grant_types: ["refresh_token"]', async () => {
			clients.set('refresh-only', {
				client_id: 'refresh-only',
				token_endpoint_auth_method: 'none',
				grant_types: JSON.stringify(['refresh_token']),
				redirect_uris: JSON.stringify([REDIRECT]),
				client_id_issued_at: 1700000000,
			});
			seedCode('code-ro', { client_id: 'refresh-only' });
			const res = await handleToken(
				{ headers: {} },
				{
					grant_type: 'authorization_code',
					code: 'code-ro',
					code_verifier: CODE_VERIFIER,
					redirect_uri: REDIRECT,
					client_id: 'refresh-only',
				},
				mcpConfig
			);
			assert.equal(res.status, 400);
			assert.equal(res.body.error, 'unauthorized_client');
			assert.equal(codes.has('code-ro'), true, 'code not consumed on rejected grant');
		});

		it('allows authorization_code exchange when grant_types is absent (legacy default includes authorization_code)', async () => {
			// public-1 has no grant_types field (legacy record) — must succeed.
			seedCode('code-legacy');
			const res = await handleToken(
				{ headers: {} },
				{
					grant_type: 'authorization_code',
					code: 'code-legacy',
					code_verifier: CODE_VERIFIER,
					redirect_uri: REDIRECT,
					client_id: 'public-1',
				},
				mcpConfig
			);
			assert.equal(res.status, 200);
			assert.ok(res.body.access_token, 'access token issued for legacy client');
		});
	});
});

describe('handleToken — client_credentials grant (#162)', () => {
	let originalDatabases;
	let clients;
	let keys;
	let jtis;
	let hookEvents;

	const edKeypair = generateKeyPairSync('ed25519');
	const AGENT_JWK = edKeypair.publicKey.export({ format: 'jwk' });
	const AGENT_CLIENT_ID = 'https://agents.example.com/fleet/agent-1.json';
	const TOKEN_ENDPOINT = `${ISSUER}/oauth/mcp/token`;

	const AGENT_DOC = {
		client_id: AGENT_CLIENT_ID,
		client_name: 'Fleet Agent 1',
		grant_types: ['client_credentials'],
		token_endpoint_auth_method: 'private_key_jwt',
		jwks: { keys: [AGENT_JWK] },
	};

	const ccConfig = {
		...mcpConfig,
		clientIdMetadataDocuments: { allowedHosts: ['agents.example.com'] },
		clientCredentials: { enabled: true, accessTokenTtl: 300 },
	};

	const hookManager = {
		callOnMCPTokenIssued(event) {
			hookEvents.push(event);
		},
	};

	function signAssertion(overrides = {}) {
		const now = Math.floor(Date.now() / 1000);
		const {
			iss = AGENT_CLIENT_ID,
			sub = iss,
			aud = TOKEN_ENDPOINT,
			exp = now + 30,
			iat = now,
			jti = randomBytes(8).toString('hex'),
			key = edKeypair.privateKey,
		} = overrides;
		const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
		const payload = Buffer.from(JSON.stringify({ iss, sub, aud, exp, iat, jti })).toString('base64url');
		const signature = sign(null, Buffer.from(`${header}.${payload}`), key).toString('base64url');
		return `${header}.${payload}.${signature}`;
	}

	function grantBody(overrides = {}) {
		return {
			grant_type: 'client_credentials',
			client_id: AGENT_CLIENT_ID,
			client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
			client_assertion: signAssertion(),
			...overrides,
		};
	}

	before(() => {
		originalDatabases = global.databases;
	});
	after(() => {
		global.databases = originalDatabases;
		_setDnsLookup(null);
		_setFetch(null);
	});

	beforeEach(() => {
		resetMCPClientsTableCache();
		resetMCPKeysTableCache();
		resetMCPAssertionJtisTableCache();
		_clearCimdCache();
		_resetGrantRateLimiter();
		hookEvents = [];

		clients = new Map();
		keys = new Map();
		jtis = new Map();
		keys.set(SIGNING_KEY_ID, {
			kid: SIGNING_KEY_ID,
			alg: 'RS256',
			public_key_pem: keypair.publicKey,
			private_key_pem: keypair.privateKey,
			created_at: 1700000000,
		});
		// A DCR public client, to prove stored clients can't use this grant.
		clients.set('public-1', {
			client_id: 'public-1',
			token_endpoint_auth_method: 'none',
			redirect_uris: JSON.stringify([REDIRECT]),
			client_id_issued_at: 1700000000,
		});
		// A stored record wearing the full credentials shape — must still be
		// rejected by the grant's CIMD pin (no allowlist gate on the DCR path).
		clients.set('agent-dcr-1', {
			client_id: 'agent-dcr-1',
			token_endpoint_auth_method: 'private_key_jwt',
			grant_types: JSON.stringify(['client_credentials']),
			client_id_issued_at: 1700000000,
		});

		global.databases = {
			oauth: {
				harper_oauth_mcp_clients: makeTable(clients, 'client_id'),
				harper_oauth_mcp_keys: makeTable(keys, 'kid'),
				mcp_assertion_jtis: makeTable(jtis, 'id'),
			},
		};

		// Serve the agent's CIMD document through the stubbed resolver.
		_setDnsLookup(async () => [{ address: '93.184.216.34', family: 4 }]);
		_setFetch(async () => {
			const bytes = Buffer.from(JSON.stringify(AGENT_DOC));
			return {
				status: 200,
				headers: new Map([
					['content-type', 'application/json'],
					['content-length', String(bytes.length)],
				]),
				body: {
					getReader: () => {
						let sent = false;
						return {
							read: async () =>
								sent ? { done: true, value: undefined } : ((sent = true), { done: false, value: bytes }),
							cancel: () => {},
						};
					},
				},
			};
		});
	});

	it('accepts the issuer and, by default, the token endpoint as the assertion audience', async () => {
		for (const aud of [ISSUER, TOKEN_ENDPOINT]) {
			const res = await handleToken({ headers: {} }, grantBody({ client_assertion: signAssertion({ aud }) }), ccConfig);
			assert.equal(res.status, 200, `${aud}: ${JSON.stringify(res.body)}`);
		}
	});

	it('accepts only the issuer once acceptTokenEndpointAudience is false', async () => {
		const issuerOnly = {
			...ccConfig,
			clientCredentials: { ...ccConfig.clientCredentials, acceptTokenEndpointAudience: false },
		};
		const viaEndpoint = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: signAssertion({ aud: TOKEN_ENDPOINT }) }),
			issuerOnly
		);
		assert.equal(viaEndpoint.status, 401);
		assert.match(viaEndpoint.body.error_description, /aud does not match/);
		const viaIssuer = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: signAssertion({ aud: ISSUER }) }),
			issuerOnly
		);
		assert.equal(viaIssuer.status, 200, JSON.stringify(viaIssuer.body));
	});

	it('issues a short-TTL token with no refresh token (sub = client identity)', async () => {
		const res = await handleToken({ headers: {} }, grantBody(), ccConfig, hookManager);
		assert.equal(res.status, 200, JSON.stringify(res.body));
		assert.equal(res.body.token_type, 'Bearer');
		assert.equal(res.body.expires_in, 300);
		assert.equal(res.body.refresh_token, undefined, 'client_credentials must never issue a refresh token');
		const claims = verifyAccessToken(res.body.access_token, keypair.publicKey);
		assert.equal(claims.sub, AGENT_CLIENT_ID);
		assert.equal(claims.aud, RESOURCE);
		assert.equal(claims.client_id, AGENT_CLIENT_ID);
		assert.equal(hookEvents.length, 1);
		assert.equal(hookEvents[0].type, 'client_credentials');
	});

	it('rejects a replayed jti', async () => {
		const body = grantBody();
		const first = await handleToken({ headers: {} }, body, ccConfig);
		assert.equal(first.status, 200);
		const replay = await handleToken({ headers: {} }, body, ccConfig);
		assert.equal(replay.status, 400);
		assert.equal(replay.body.error, 'invalid_grant');
		assert.match(replay.body.error_description, /already been used/);
	});

	it('rejects a wrong audience', async () => {
		const res = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: signAssertion({ aud: 'https://other.example.com/token' }) }),
			ccConfig
		);
		assert.equal(res.status, 401);
		assert.equal(res.body.error, 'invalid_client');
		assert.match(res.body.error_description, /aud/);
	});

	it('rejects an expired assertion', async () => {
		const past = Math.floor(Date.now() / 1000) - 120;
		const res = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: signAssertion({ exp: past + 30, iat: past }) }),
			ccConfig
		);
		assert.equal(res.status, 401);
		assert.equal(res.body.error, 'invalid_client');
	});

	it('rejects an assertion signed by a different key', async () => {
		const rogue = generateKeyPairSync('ed25519');
		const res = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: signAssertion({ key: rogue.privateKey }) }),
			ccConfig
		);
		assert.equal(res.status, 401);
		assert.match(res.body.error_description, /signature/);
	});

	it('rejects an iss/client_id mismatch', async () => {
		const res = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: signAssertion({ iss: 'https://agents.example.com/fleet/agent-2.json' }) }),
			ccConfig
		);
		assert.equal(res.status, 401);
		assert.match(res.body.error_description, /iss/);
	});

	it('accepts an exact resource match and rejects any other target', async () => {
		const ok = await handleToken({ headers: {} }, grantBody({ resource: RESOURCE }), ccConfig);
		assert.equal(ok.status, 200);
		const bad = await handleToken({ headers: {} }, grantBody({ resource: `${RESOURCE}/sub` }), ccConfig);
		assert.equal(bad.status, 400);
		assert.equal(bad.body.error, 'invalid_target');
	});

	it('refuses an additional resource as the target', async () => {
		const APP = 'https://app.example.com/app';
		const res = await handleToken({ headers: {} }, grantBody({ resource: APP }), {
			...ccConfig,
			additionalResources: [{ resource: APP, clientIds: [AGENT_CLIENT_ID] }],
		});
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'invalid_target');
	});

	it('does not burn the jti on a resource mismatch — the same assertion retries successfully', async () => {
		const assertion = signAssertion();
		const bad = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: assertion, resource: `${RESOURCE}/sub` }),
			ccConfig
		);
		assert.equal(bad.body.error, 'invalid_target');
		const retry = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: assertion, resource: RESOURCE }),
			ccConfig
		);
		assert.equal(retry.status, 200, 'a recoverable request-param mistake must not consume the single-use jti');
	});

	it('is indistinguishable from an unknown grant when disabled', async () => {
		const res = await handleToken({ headers: {} }, grantBody(), mcpConfig);
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'unsupported_grant_type');
		assert.equal(res.body.error_description, 'grant_type must be authorization_code or refresh_token');
	});

	it('requires the RFC 7523 assertion type and the assertion itself', async () => {
		const wrongType = await handleToken({ headers: {} }, grantBody({ client_assertion_type: 'urn:nope' }), ccConfig);
		assert.equal(wrongType.status, 400);
		assert.equal(wrongType.body.error, 'invalid_request');
		const missing = await handleToken({ headers: {} }, grantBody({ client_assertion: undefined }), ccConfig);
		assert.equal(missing.status, 400);
		assert.equal(missing.body.error, 'invalid_request');
	});

	it('rejects a Basic header or client_secret riding along (key possession only)', async () => {
		const withBasic = await handleToken({ headers: basicHeader('admin', 'admin-secret') }, grantBody(), ccConfig);
		assert.equal(withBasic.status, 400);
		assert.equal(withBasic.body.error, 'invalid_request');
		const withSecret = await handleToken({ headers: {} }, grantBody({ client_secret: 'oops' }), ccConfig);
		assert.equal(withSecret.status, 400);
		// RFC 9110 §11.1: auth schemes are case-insensitive — a lowercase
		// `basic` must not slip past the mixed-auth guard.
		const lowercase = await handleToken(
			{ headers: { authorization: basicHeader('admin', 'admin-secret').authorization.replace(/^Basic/, 'basic') } },
			grantBody(),
			ccConfig
		);
		assert.equal(lowercase.status, 400);
		assert.equal(lowercase.body.error, 'invalid_request');
	});

	it('rejects an assertion over the verifier bound before resolving the client', async () => {
		let lookups = 0;
		_setDnsLookup(async () => {
			lookups += 1;
			return [{ address: '93.184.216.34', family: 4 }];
		});
		const real = signAssertion();
		const [h, p] = real.split('.');
		const at = (length) => `${h}.${p}.${'A'.repeat(length - h.length - p.length - 2)}`;
		const over = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: at(MAX_ASSERTION_LENGTH + 1) }),
			ccConfig
		);
		assert.equal(over.status, 401);
		assert.equal(over.body.error, 'invalid_client');
		assert.match(over.body.error_description, /exceeds the maximum allowed length/);
		assert.equal(lookups, 0, 'no document resolution');
		// At the bound, the request proceeds to resolution (and then fails verification).
		const atBound = await handleToken(
			{ headers: {} },
			grantBody({ client_assertion: at(MAX_ASSERTION_LENGTH) }),
			ccConfig
		);
		assert.equal(atBound.status, 401);
		assert.equal(lookups, 1);
	});

	it('rejects a stored (DCR) client on this grant', async () => {
		const res = await handleToken({ headers: {} }, grantBody({ client_id: 'public-1' }), ccConfig);
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'unauthorized_client');
	});

	it('rejects a stored client even when it wears the full credentials shape (CIMD pin)', async () => {
		const res = await handleToken({ headers: {} }, grantBody({ client_id: 'agent-dcr-1' }), ccConfig);
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'unauthorized_client');
	});

	it('rate-limits issuance per client — 429 + slow_down + Retry-After (#163)', async () => {
		const limited = { ...ccConfig, clientCredentials: { ...ccConfig.clientCredentials, rateLimit: 2 } };
		assert.equal((await handleToken({ headers: {} }, grantBody(), limited)).status, 200);
		assert.equal((await handleToken({ headers: {} }, grantBody(), limited)).status, 200);
		const blocked = await handleToken({ headers: {} }, grantBody(), limited);
		assert.equal(blocked.status, 429);
		assert.equal(blocked.body.error, 'slow_down');
		assert.ok(Number(blocked.headers['Retry-After']) >= 1, 'Retry-After carries seconds until a token refills');
	});

	it('rejects an over-length client_id before it becomes a rate-limiter key', async () => {
		const longId = 'https://agents.example.com/' + 'a'.repeat(2100) + '.json';
		const res = await handleToken({ headers: {} }, grantBody({ client_id: longId }), ccConfig);
		assert.equal(res.status, 400);
		assert.equal(res.body.error, 'invalid_request');
		assert.match(res.body.error_description, /client_id exceeds the maximum length/);
	});

	it('rateLimit: false disables the issuance limiter', async () => {
		const unlimited = { ...ccConfig, clientCredentials: { ...ccConfig.clientCredentials, rateLimit: false } };
		for (let i = 0; i < 5; i++) {
			assert.equal((await handleToken({ headers: {} }, grantBody(), unlimited)).status, 200);
		}
	});

	it('bogus assertions cannot drain a real client’s issuance quota (limiter is post-auth)', async () => {
		// The limiter is keyed by the client_id but debited only AFTER
		// proof-of-possession. An attacker who knows the victim’s public CIMD
		// client_id but not its key can flood the endpoint; every request fails
		// verification (401) and none touches the victim’s bucket.
		const limited = { ...ccConfig, clientCredentials: { ...ccConfig.clientCredentials, rateLimit: 2 } };
		const rogue = generateKeyPairSync('ed25519');
		for (let i = 0; i < 5; i++) {
			const forged = await handleToken(
				{ headers: {} },
				grantBody({ client_assertion: signAssertion({ key: rogue.privateKey }) }),
				limited
			);
			assert.equal(forged.status, 401, 'forged assertion rejected');
		}
		// The genuine agent’s quota is untouched: two valid mints still succeed.
		assert.equal((await handleToken({ headers: {} }, grantBody(), limited)).status, 200);
		assert.equal((await handleToken({ headers: {} }, grantBody(), limited)).status, 200);
	});

	it('invalid_target refusals are not charged to the issuance limit', async () => {
		const limited = { ...ccConfig, clientCredentials: { ...ccConfig.clientCredentials, rateLimit: 2 } };
		for (const resource of [`${RESOURCE}/sub`, [RESOURCE, `${RESOURCE}/sub`]]) {
			const refused = await handleToken({ headers: {} }, grantBody({ resource }), limited);
			assert.equal(refused.status, 400, JSON.stringify(refused.body));
			assert.equal(refused.body.error, 'invalid_target');
		}
		const valid = await handleToken({ headers: {} }, grantBody({ resource: RESOURCE }), limited);
		assert.equal(valid.status, 200, JSON.stringify(valid.body));
	});
});
