import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
	normalizeAdditionalResources,
	findProtectedResource,
	resourceAdmitsClient,
	grantResourceAdmitsClient,
	resourcePathTable,
	resourceOwningPath,
} from '../../../dist/lib/mcp/protectedResources.js';

const ISSUER = 'https://app.example.com';
const APP = 'https://app.example.com/app';

function normalized(additionalResources, extra = {}) {
	const cfg = { enabled: true, issuer: ISSUER, ...extra, additionalResources };
	normalizeAdditionalResources(cfg);
	return cfg;
}

describe('normalizeAdditionalResources', () => {
	it('treats an absent or null list as none', () => {
		for (const value of [undefined, null]) {
			const cfg = normalized(value);
			assert.equal('additionalResources' in cfg, false);
		}
	});

	it('normalizes entries: a scalar clientIds becomes a list, ids are trimmed', () => {
		const cfg = normalized([{ resource: APP, clientIds: ' native-app ' }]);
		assert.deepEqual(cfg.additionalResources, [{ resource: APP, clientIds: ['native-app'] }]);
	});

	it('rejects a list that is not a list, and entries that are not mappings', () => {
		assert.throws(() => normalized('${APP_RESOURCES}'), /must be a list/);
		assert.throws(() => normalized({ resource: APP }), /must be a list/);
		for (const entry of [null, 'https://app.example.com/app', [APP]]) {
			assert.throws(() => normalized([entry]), /additionalResources\[0\] must be a mapping/);
		}
	});

	it('rejects a resource that is not an absolute http(s) URL without query, fragment, or credentials', () => {
		for (const resource of [
			undefined,
			null,
			42,
			'${APP_RESOURCE}/app',
			'/app',
			'ftp://app.example.com/app',
			'https://app.example.com/app?x=1',
			'https://app.example.com/app#x',
			'https://user:pass@app.example.com/app',
		]) {
			assert.throws(
				() => normalized([{ resource, clientIds: ['a'] }]),
				/resource must be an absolute http\(s\) URL/,
				String(resource)
			);
		}
	});

	it('skips an entry whose resource is blank or an unset ${VAR}, warning once, and keeps the rest', () => {
		const OTHER = 'https://app.example.com/other';
		for (const resource of ['', '   ', '${APP_RESOURCE}', ' ${APP_RESOURCE} ']) {
			const warnings = [];
			const cfg = {
				enabled: true,
				issuer: ISSUER,
				additionalResources: [
					{ resource, clientIds: ['native-app'] },
					{ resource: OTHER, clientIds: ['b'] },
				],
			};
			normalizeAdditionalResources(cfg, { warn: (message) => warnings.push(message) });
			assert.deepEqual(cfg.additionalResources, [{ resource: OTHER, clientIds: ['b'] }], JSON.stringify(resource));
			assert.equal(warnings.length, 1);
			assert.ok(warnings[0].includes(`additionalResources[0].resource is not set (got ${JSON.stringify(resource)})`));
			assert.deepEqual(
				resourcePathTable(cfg)
					.entries.map((entry) => entry.target.resource)
					.sort(),
				[`${ISSUER}/mcp`, OTHER].sort(),
				'the skipped entry claims no path'
			);
		}
		assert.deepEqual(normalized([{ resource: '${APP_RESOURCE}', clientIds: ['a'] }]).additionalResources, []);
	});

	it('still rejects a malformed entry after a skipped one', () => {
		assert.throws(
			() =>
				normalized([
					{ resource: '${APP_RESOURCE}', clientIds: ['a'] },
					{ resource: 'https://app.example.com/app?x=1', clientIds: ['b'] },
				]),
			/additionalResources\[1\]\.resource must be an absolute/
		);
	});

	it('validates the clientIds of an entry whose resource is unset', () => {
		for (const clientIds of [undefined, [], ['${IOS_CLIENT_ID}'], [7]]) {
			assert.throws(
				() => normalized([{ resource: '${APP_RESOURCE}', clientIds }]),
				/additionalResources\[0\]\.clientIds/,
				JSON.stringify(clientIds)
			);
		}
	});

	it('freezes the normalized list and its entries, leaving each clientIds list editable', () => {
		const cfg = normalized([{ resource: APP, clientIds: ['a'] }]);
		const [entry] = cfg.additionalResources;
		assert.throws(() => cfg.additionalResources.push({ resource: `${ISSUER}/b`, clientIds: ['b'] }), TypeError);
		assert.throws(() => {
			entry.resource = `${ISSUER}/b`;
		}, TypeError);
		entry.clientIds.push('b');
		assert.deepEqual(entry.clientIds, ['a', 'b']);
	});

	it('does not echo credentials from a rejected resource', () => {
		assert.throws(
			() => normalized([{ resource: 'https://user:hunter2@app.example.com/app', clientIds: ['a'] }]),
			(err) => !err.message.includes('hunter2')
		);
	});

	it('requires the canonical form a client will send', () => {
		for (const resource of [
			'HTTPS://app.example.com/app',
			'https://APP.example.com/app',
			'https://app.example.com:443/app',
		]) {
			assert.throws(() => normalized([{ resource, clientIds: ['a'] }]), /canonical form/, resource);
		}
	});

	it('refuses the origin root and ambiguous paths', () => {
		for (const resource of ['https://app.example.com', 'https://app.example.com/']) {
			assert.throws(() => normalized([{ resource, clientIds: ['a'] }]), /never the origin root/, resource);
		}
		for (const resource of [
			'https://app.example.com/a//b',
			'https://app.example.com/a%2Fb',
			'https://app.example.com/a%5Cb',
		]) {
			assert.throws(() => normalized([{ resource, clientIds: ['a'] }]), /encoded-separator segments/, resource);
		}
	});

	it('refuses a path that overlaps the default resource or another entry, in either direction', () => {
		for (const [resources, extra] of [
			[[{ resource: 'https://app.example.com/mcp/app', clientIds: ['a'] }], {}],
			[[{ resource: 'https://app.example.com/mcp', clientIds: ['a'] }], {}],
			[[{ resource: 'https://other.example.com/mcp', clientIds: ['a'] }], {}],
			[[{ resource: 'https://app.example.com/v1', clientIds: ['a'] }], { resource: 'https://app.example.com/v1/mcp' }],
			[
				[
					{ resource: APP, clientIds: ['a'] },
					{ resource: `${APP}/admin`, clientIds: ['b'] },
				],
				{},
			],
			[
				[
					{ resource: APP, clientIds: ['a'] },
					{ resource: `${APP}/`, clientIds: ['b'] },
				],
				{},
			],
		]) {
			assert.throws(() => normalized(resources, extra), /overlaps/);
		}
	});

	it('allows segment-distinct look-alike paths', () => {
		const cfg = normalized([
			{ resource: APP, clientIds: ['a'] },
			{ resource: 'https://app.example.com/apps', clientIds: ['b'] },
			{ resource: 'https://app.example.com/mcpx', clientIds: ['c'] },
		]);
		assert.equal(cfg.additionalResources.length, 3);
	});

	it('requires at least one client id, each a real string', () => {
		assert.throws(() => normalized([{ resource: APP }]), /clientIds must list at least one/);
		assert.throws(() => normalized([{ resource: APP, clientIds: [] }]), /clientIds must list at least one/);
		for (const id of ['', '  ', 7, null, '${IOS_CLIENT_ID}']) {
			assert.throws(() => normalized([{ resource: APP, clientIds: [id] }]), /clientIds entries/, String(id));
		}
	});
});

describe('resource lookups', () => {
	const cfg = normalized([{ resource: APP, clientIds: ['native-app'] }], { resource: `${ISSUER}/mcp` });

	it('finds the default resource (open to every client) and each additional resource (its clients only)', () => {
		const app = findProtectedResource(APP, undefined, cfg);
		assert.equal(app.isDefault, false);
		assert.equal(resourceAdmitsClient(app, 'native-app'), true);
		assert.equal(resourceAdmitsClient(app, 'https://claude.ai/oauth/mcp-oauth-client-metadata'), false);
		assert.equal(resourceAdmitsClient(app, undefined), false);
		const mcp = findProtectedResource(`${ISSUER}/mcp`, undefined, cfg);
		assert.equal(mcp.isDefault, true);
		assert.equal(resourceAdmitsClient(mcp, 'anyone'), true);
		assert.equal(findProtectedResource(`${APP}/`, undefined, cfg), undefined);
		assert.equal(findProtectedResource(undefined, undefined, cfg), undefined);
	});

	it('returns the cached target on every lookup of an unchanged config', () => {
		assert.equal(findProtectedResource(APP, undefined, cfg), findProtectedResource(APP, undefined, cfg));
		assert.equal(
			findProtectedResource(`${ISSUER}/mcp`, undefined, cfg),
			findProtectedResource(`${ISSUER}/mcp`, undefined, cfg)
		);
	});

	it('honors a grant only while its resource is configured and admits the client', () => {
		assert.equal(grantResourceAdmitsClient(APP, 'native-app', undefined, cfg), true);
		assert.equal(grantResourceAdmitsClient(APP, 'other', undefined, cfg), false);
		assert.equal(grantResourceAdmitsClient('https://app.example.com/gone', 'native-app', undefined, cfg), false);
		assert.equal(
			grantResourceAdmitsClient(undefined, 'anyone', undefined, cfg),
			true,
			'unbound grants are left to signing'
		);
	});

	it('maps request paths to the resource that owns them, segment-bounded', () => {
		const table = resourcePathTable(cfg);
		assert.equal(resourceOwningPath(table, '/app').target.resource, APP);
		assert.equal(resourceOwningPath(table, '/app/x/y').target.resource, APP);
		assert.equal(resourceOwningPath(table, '/mcp').target.isDefault, true);
		for (const path of ['/apps', '/', '/Table/1', '/mcpx']) {
			assert.equal(resourceOwningPath(table, path), undefined, path);
		}
	});

	it('rebuilds the path table when the resource list changes on the same config object', () => {
		const live = normalized([{ resource: APP, clientIds: ['native-app'] }]);
		assert.ok(resourceOwningPath(resourcePathTable(live), '/app'));
		live.additionalResources = undefined;
		assert.equal(resourceOwningPath(resourcePathTable(live), '/app'), undefined);
	});

	it('rebuilds for a list that is not frozen when it is edited in place, and only then', () => {
		const B = `${ISSUER}/b`;
		const list = [
			{ resource: APP, clientIds: ['native-app'] },
			{ resource: B, clientIds: ['native-app'] },
		];
		const live = { enabled: true, issuer: ISSUER, additionalResources: list };
		const table = resourcePathTable(live);
		assert.equal(resourcePathTable(live), table, 'unchanged: the cached table');
		list.splice(0, 1);
		assert.equal(findProtectedResource(APP, undefined, live), undefined, 'a removed entry');
		assert.equal(resourceOwningPath(resourcePathTable(live), '/app'), undefined);
		list.push({ resource: APP, clientIds: ['native-app'] });
		assert.equal(findProtectedResource(APP, undefined, live)?.resource, APP, 'an added entry');
		list[0].resource = `${ISSUER}/c`;
		assert.equal(findProtectedResource(B, undefined, live), undefined, 'a resource edited in place');
		assert.equal(resourceOwningPath(resourcePathTable(live), '/c')?.target.resource, `${ISSUER}/c`);
		list[1] = { resource: APP, clientIds: ['other'] };
		assert.equal(grantResourceAdmitsClient(APP, 'native-app', undefined, live), false, 'an entry replaced in place');
		assert.equal(grantResourceAdmitsClient(APP, 'other', undefined, live), true);
		list.pop();
		assert.equal(findProtectedResource(APP, undefined, live), undefined, 'the last entry removed');
	});

	it('compares the entries of a frozen list that holds entries which are not frozen', () => {
		const entry = { resource: APP, clientIds: ['native-app'] };
		const live = { enabled: true, issuer: ISSUER, additionalResources: Object.freeze([entry]) };
		assert.equal(findProtectedResource(APP, undefined, live)?.resource, APP);
		entry.resource = `${ISSUER}/c`;
		assert.equal(findProtectedResource(APP, undefined, live), undefined);
		assert.equal(findProtectedResource(`${ISSUER}/c`, undefined, live)?.resource, `${ISSUER}/c`);
	});

	it('applies an allowlist edited in place without a rebuild', () => {
		const live = normalized([{ resource: APP, clientIds: ['native-app'] }]);
		const before = findProtectedResource(APP, undefined, live);
		live.additionalResources[0].clientIds.splice(0, 1, 'other');
		assert.equal(findProtectedResource(APP, undefined, live), before, 'the table was not rebuilt');
		assert.equal(resourceAdmitsClient(before, 'native-app'), false);
		assert.equal(resourceAdmitsClient(before, 'other'), true);
		assert.equal(grantResourceAdmitsClient(APP, 'native-app', undefined, live), false);
	});

	it('finds the owner among resources that share a first path segment, few or many', () => {
		const A = 'https://app.example.com/api/a';
		const B = 'https://app.example.com/api/b';
		for (const extra of [0, 12]) {
			const others = Array.from({ length: extra }, (_, i) => ({
				resource: `https://app.example.com/x${i}`,
				clientIds: ['x'],
			}));
			const table = resourcePathTable(
				normalized([...others, { resource: A, clientIds: ['x'] }, { resource: B, clientIds: ['x'] }])
			);
			assert.equal(resourceOwningPath(table, '/api/b').target.resource, B, `${extra}`);
			assert.equal(resourceOwningPath(table, '/api/b/x').target.resource, B, `${extra}`);
			assert.equal(resourceOwningPath(table, '/api/a/x').target.resource, A, `${extra}`);
			assert.equal(
				resourceOwningPath(table, '/x11/y')?.target.resource,
				extra ? 'https://app.example.com/x11' : undefined
			);
			assert.equal(resourceOwningPath(table, '/mcp').target.isDefault, true, `${extra}`);
			for (const path of ['/api', '/api/c', '/api/bb', '/', '/x1x']) {
				assert.equal(resourceOwningPath(table, path), undefined, `${extra} ${path}`);
			}
		}
	});

	it('keeps the placeholder default URI out of the lookup when neither mcp.issuer nor mcp.resource is set', () => {
		const cfg = { enabled: true };
		const table = resourcePathTable(cfg);
		const placeholder = table.entries.find((entry) => entry.target.isDefault).target.resource;
		const request = { host: 'app.example.com', headers: {} };
		assert.equal(findProtectedResource(placeholder, request, cfg), undefined, placeholder);
		assert.equal(findProtectedResource('https://app.example.com/mcp', request, cfg)?.isDefault, true);
		assert.equal(resourceOwningPath(table, '/mcp/x')?.target.isDefault, true, 'its path still counts');
	});

	it('lets a resource whose URI does not parse own every path', () => {
		const table = resourcePathTable({
			enabled: true,
			issuer: ISSUER,
			additionalResources: [{ resource: 'not a url', clientIds: ['x'] }],
		});
		for (const path of ['/', '/anything', '/mcp']) {
			assert.equal(resourceOwningPath(table, path)?.pathname, null, path);
		}
	});

	it('lets an origin-root default resource own no path', () => {
		const table = resourcePathTable({ enabled: true, issuer: ISSUER, resource: `${ISSUER}/` });
		assert.equal(resourceOwningPath(table, '/anything'), undefined);
	});
});
