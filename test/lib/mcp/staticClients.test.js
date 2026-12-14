import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeStaticClients, findStaticClient } from '../../../dist/lib/mcp/staticClients.js';
import { resolveClient } from '../../../dist/lib/mcp/cimd.js';
import { resetMCPClientsTableCache } from '../../../dist/lib/mcp/clientStore.js';

const NATIVE_REDIRECT = 'https://fabric.example.com/app/oauth/callback';

function normalized(staticClients) {
	const cfg = { enabled: true, staticClients };
	normalizeStaticClients(cfg);
	return cfg;
}

describe('normalizeStaticClients', () => {
	it('treats an absent or null list as none', () => {
		for (const value of [undefined, null]) {
			assert.equal('staticClients' in normalized(value), false);
		}
	});

	it('normalizes entries: a scalar redirectUris becomes a list, clientName is trimmed', () => {
		const cfg = normalized([{ clientId: 'native-app', redirectUris: NATIVE_REDIRECT, clientName: ' Harper ' }]);
		assert.deepEqual(cfg.staticClients, [
			{ clientId: 'native-app', redirectUris: [NATIVE_REDIRECT], clientName: 'Harper' },
		]);
	});

	it('rejects a list that is not a list, and entries that are not mappings', () => {
		assert.throws(() => normalized('${STATIC_CLIENTS}'), /must be a list/);
		for (const entry of [null, 'native-app', ['native-app']]) {
			assert.throws(() => normalized([entry]), /staticClients\[0\] must be a mapping/);
		}
	});

	it('rejects client ids that are empty, non-ASCII, placeholders, URLs, UUIDs, or too long', () => {
		for (const [clientId, pattern] of [
			[undefined, /visible ASCII/],
			['', /visible ASCII/],
			['has space', /visible ASCII/],
			['café', /visible ASCII/],
			['${IOS_CLIENT_ID}', /visible ASCII/],
			['x'.repeat(2049), /visible ASCII/],
			['https://app.example.com/client.json', /Client ID Metadata Documents/],
			['4b3c2a10-1d2e-4f5a-8b9c-0d1e2f3a4b5c', /dynamically registered/],
		]) {
			assert.throws(() => normalized([{ clientId, redirectUris: [NATIVE_REDIRECT] }]), pattern, String(clientId));
		}
	});

	it('rejects a client id configured twice', () => {
		assert.throws(
			() =>
				normalized([
					{ clientId: 'native-app', redirectUris: [NATIVE_REDIRECT] },
					{ clientId: 'native-app', redirectUris: [NATIVE_REDIRECT] },
				]),
			/configured more than once/
		);
	});

	it('requires redirect URIs that are https, or http on a loopback host, without a fragment', () => {
		assert.throws(() => normalized([{ clientId: 'a' }]), /at least one redirect URI/);
		assert.throws(() => normalized([{ clientId: 'a', redirectUris: [] }]), /at least one redirect URI/);
		for (const uri of [
			'http://fabric.example.com/cb',
			'com.example.app://callback',
			'https://fabric.example.com/cb#x',
			'${IOS_REDIRECT_URI}/cb',
			42,
		]) {
			assert.throws(() => normalized([{ clientId: 'a', redirectUris: [uri] }]), /redirectUris/, String(uri));
			assert.throws(
				() => normalized([{ clientId: 'a', redirectUris: ['${IOS_REDIRECT_URI}', uri] }]),
				/redirectUris/,
				`${String(uri)} beside an unset one`
			);
		}
		const ok = normalized([
			{ clientId: 'cli', redirectUris: ['http://127.0.0.1/callback', 'http://localhost:8765/cb'] },
		]);
		assert.equal(ok.staticClients[0].redirectUris.length, 2);
	});

	it('skips a client whose redirect URIs are all blank or unset ${VAR}s, warning once, and keeps the rest', () => {
		for (const redirectUris of ['', '${IOS_REDIRECT_URI}', ['${IOS_REDIRECT_URI}'], [' ', ' ${IOS_REDIRECT_URI} ']]) {
			const warnings = [];
			const cfg = {
				enabled: true,
				staticClients: [
					{ clientId: 'native-app', redirectUris },
					{ clientId: 'cli', redirectUris: ['http://127.0.0.1/callback'] },
				],
			};
			normalizeStaticClients(cfg, { warn: (message) => warnings.push(message) });
			assert.deepEqual(
				cfg.staticClients.map((client) => client.clientId),
				['cli'],
				JSON.stringify(redirectUris)
			);
			assert.equal(findStaticClient('native-app', cfg), undefined);
			assert.equal(warnings.length, 1);
			assert.match(warnings[0], /staticClients\[0\]\.redirectUris has none set .*"native-app"/);
		}
	});

	it('drops an unset redirect URI from a client that has another, warning once', () => {
		const warnings = [];
		const cfg = {
			enabled: true,
			staticClients: [{ clientId: 'native-app', redirectUris: ['${IOS_REDIRECT_URI}', NATIVE_REDIRECT] }],
		};
		normalizeStaticClients(cfg, { warn: (message) => warnings.push(message) });
		assert.deepEqual(cfg.staticClients, [{ clientId: 'native-app', redirectUris: [NATIVE_REDIRECT] }]);
		assert.deepEqual(warnings, [
			'OAuth: mcp.staticClients[0].redirectUris: ignoring ["${IOS_REDIRECT_URI}"], which is not set',
		]);
	});

	it('rejects an empty or non-string clientName', () => {
		for (const clientName of ['', '  ', 42]) {
			assert.throws(() => normalized([{ clientId: 'a', redirectUris: [NATIVE_REDIRECT], clientName }]), /clientName/);
		}
	});
});

describe('static client resolution', () => {
	const cfg = normalized([{ clientId: 'native-app', redirectUris: [NATIVE_REDIRECT], clientName: 'Harper' }]);
	let originalDatabases;
	let storeReads;

	before(() => {
		originalDatabases = global.databases;
	});
	after(() => {
		global.databases = originalDatabases;
	});
	beforeEach(() => {
		resetMCPClientsTableCache();
		storeReads = [];
		global.databases = {
			oauth: {
				harper_oauth_mcp_clients: {
					get: async (id) => {
						storeReads.push(id);
						return null;
					},
				},
			},
		};
	});

	it('builds a public client record from config', () => {
		assert.deepEqual(findStaticClient('native-app', cfg), {
			client_id: 'native-app',
			client_name: 'Harper',
			redirect_uris: [NATIVE_REDIRECT],
			grant_types: ['authorization_code', 'refresh_token'],
			response_types: ['code'],
			token_endpoint_auth_method: 'none',
			client_id_issued_at: 0,
		});
		assert.equal(findStaticClient('other', cfg), undefined);
		assert.equal(findStaticClient('native-app', undefined), undefined);
	});

	it('resolves a static client without reading the DCR store, and falls through for others', async () => {
		const client = await resolveClient('native-app', cfg);
		assert.equal(client.client_id, 'native-app');
		assert.deepEqual(storeReads, []);
		assert.equal(await resolveClient('other', cfg), null);
		assert.deepEqual(storeReads, ['other']);
	});

	it('hands out a fresh record each time, so a caller cannot alter the configured client', async () => {
		const first = await resolveClient('native-app', cfg);
		first.redirect_uris.push('https://evil.example.com/cb');
		const second = await resolveClient('native-app', cfg);
		assert.deepEqual(second.redirect_uris, [NATIVE_REDIRECT]);
	});
});
