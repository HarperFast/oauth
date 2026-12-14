import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { handleApplication } from '../dist/index.js';
import { OAuthResource } from '../dist/lib/resource.js';
import { _clearDiscoveryCache } from '../dist/lib/discovery.js';
import { _setFetch, _setDnsLookup } from '../dist/lib/mcp/cimd.js';
import { findStaticClient } from '../dist/lib/mcp/staticClients.js';
import { findProtectedResource } from '../dist/lib/mcp/protectedResources.js';

/**
 * Poll `condition` instead of sleeping a fixed delay after firing a config
 * change: `runUpdate`'s reload-ordering yield (`await setImmediate`) plus
 * coverage instrumentation can push the real async completion past a short
 * fixed sleep, which races rather than waits.
 */
async function waitFor(condition, { timeout = 2000, interval = 5 } = {}) {
	const deadline = Date.now() + timeout;
	for (;;) {
		if (await condition()) return;
		if (Date.now() >= deadline) throw new Error(`waitFor: condition not met within ${timeout}ms`);
		await new Promise((resolve) => setTimeout(resolve, interval));
	}
}

describe('OAuth Plugin Options Watcher', () => {
	let scope;
	let configChangeListeners;
	let closeListeners;
	let resources;
	let lastResourceSet;

	beforeEach(() => {
		// Reset listeners and resources
		configChangeListeners = [];
		closeListeners = [];
		resources = {};
		lastResourceSet = null;

		// Create mock scope
		scope = {
			logger: {
				info: () => {},
				error: () => {},
				warn: () => {},
				debug: () => {},
			},
			options: {
				_config: {
					debug: false,
					redirectUri: 'https://app.test.com/oauth',
					providers: {
						github: {
							provider: 'github',
							clientId: 'test-client-id',
							clientSecret: 'test-client-secret',
						},
					},
				},
				getAll() {
					return this._config;
				},
				on(event, listener) {
					if (event === 'change') {
						configChangeListeners.push(listener);
					}
				},
			},
			server: {
				http(middleware) {
					// Mock HTTP middleware registration
					return middleware;
				},
			},
			resources: {
				set(name, resource, exportTypes) {
					// If resource is a class with loadAsInstance = false (Resource API v2),
					// instantiate it to match Harper's behavior
					if (typeof resource === 'function' && resource.loadAsInstance === false) {
						resources[name] = new resource();
					} else {
						resources[name] = resource;
					}
					lastResourceSet = { name, resource, exportTypes };
				},
			},
			on(event, listener) {
				if (event === 'close') {
					closeListeners.push(listener);
				}
			},
		};
	});

	it('should initialize OAuth plugin and register change listener', async () => {
		await handleApplication(scope);

		// Should have registered the oauth resource
		assert.ok(resources.oauth, 'OAuth resource should be registered');
		assert.equal(lastResourceSet.resource, OAuthResource);
		assert.deepEqual(lastResourceSet.exportTypes, { mcp: false }, 'excluded from native MCP tools (#281)');

		// Should have registered a change listener
		assert.equal(configChangeListeners.length, 1, 'Should register one change listener');

		// Should have registered a close listener
		assert.equal(closeListeners.length, 1, 'Should register one close listener');
	});

	it('should fail to start when mcp.enabled but issuer is not pinned', async () => {
		scope.options._config.mcp = { enabled: true };
		await assert.rejects(handleApplication(scope), /mcp\.issuer is not set/);
	});

	it('should fail to start when only mcp.resource is pinned (issuer still Host-derived)', async () => {
		scope.options._config.mcp = { enabled: true, resource: 'https://app.example.com/mcp' };
		await assert.rejects(handleApplication(scope), /mcp\.issuer is not set/);
	});

	it('should fail to start when mcp.enabled and mcp.resource is not a valid http(s) URL (redacting embedded credentials)', async () => {
		for (const badResource of [
			'not a valid url',
			'ftp://app.example.com/mcp',
			'https://app.example.com/mcp?foo=bar',
			'https://app.example.com/mcp#frag',
		]) {
			scope.options._config.mcp = {
				enabled: true,
				issuer: 'https://app.example.com',
				resource: badResource,
			};
			await assert.rejects(handleApplication(scope), /mcp\.resource must be an absolute http\(s\) URL/);
		}

		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			resource: 'https://user:secretpass@app.example.com/mcp',
		};
		await assert.rejects(handleApplication(scope), (err) => {
			assert.match(err.message, /mcp\.resource must be an absolute http\(s\) URL/);
			assert.ok(!err.message.includes('secretpass'), `must redact credentials in error: ${err.message}`);
			return true;
		});
	});

	it('should treat an empty or whitespace-only mcp.resource as unset (falling back to <issuer>/mcp)', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			resource: '   ',
		};
		await handleApplication(scope);
		assert.ok(resources.oauth, 'OAuth resource should be registered');
		assert.equal(OAuthResource.mcpConfig.resource, undefined);
	});

	it('should start when mcp.enabled and mcp.issuer is a valid https origin', async () => {
		scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com' };
		await handleApplication(scope);
		assert.ok(resources.oauth, 'OAuth resource should be registered');
	});

	it('should start when mcp.issuer is an http origin (localhost)', async () => {
		scope.options._config.mcp = { enabled: true, issuer: 'http://localhost:9926' };
		await handleApplication(scope);
		assert.ok(resources.oauth, 'OAuth resource should be registered');
	});

	it('should start when mcp.issuer has a trailing slash (tolerated)', async () => {
		scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com/' };
		await handleApplication(scope);
		assert.ok(resources.oauth, 'OAuth resource should be registered');
	});

	it('should fail to start opt-in interactive private_key_jwt on a cleartext non-loopback issuer', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'http://app.example.com',
			clientIdMetadataDocuments: { privateKeyJwt: { enabled: true } },
		};
		await assert.rejects(handleApplication(scope), /privateKeyJwt\.enabled requires an https: mcp\.issuer/);
	});

	it('should fail to start opt-in interactive private_key_jwt with CIMD disabled', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			clientIdMetadataDocuments: { enabled: false, privateKeyJwt: { enabled: true } },
		};
		await assert.rejects(handleApplication(scope), /privateKeyJwt\.enabled requires CIMD resolution/);
	});

	it('should keep the previous startup behaviour when interactive private_key_jwt is absent or false', async () => {
		for (const [issuer, cimdEnabled] of [
			['http://app.example.com', true],
			['https://app.example.com', false],
		]) {
			for (const privateKeyJwt of [undefined, { enabled: false }]) {
				scope.options._config.mcp = {
					enabled: true,
					issuer,
					clientIdMetadataDocuments: { enabled: cimdEnabled, ...(privateKeyJwt && { privateKeyJwt }) },
				};
				await handleApplication(scope);
			}
		}
	});

	it('should start opt-in interactive private_key_jwt on an https or loopback issuer', async () => {
		for (const issuer of ['https://app.example.com', 'http://localhost:9926']) {
			scope.options._config.mcp = {
				enabled: true,
				issuer,
				clientIdMetadataDocuments: { privateKeyJwt: { enabled: true } },
			};
			await handleApplication(scope);
		}
	});

	it('should fail to start when clientCredentials is enabled without an allowedHosts allowlist', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			clientCredentials: { enabled: true },
		};
		await assert.rejects(handleApplication(scope), /requires a non-empty mcp\.clientIdMetadataDocuments\.allowedHosts/);
	});

	it('should fail to start when clientCredentials is enabled but CIMD is disabled', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			clientCredentials: { enabled: true },
			clientIdMetadataDocuments: { enabled: false, allowedHosts: ['agents.example.com'] },
		};
		await assert.rejects(handleApplication(scope), /requires CIMD resolution/);
	});

	it('should start when clientCredentials is enabled with a pinned allowlist', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			clientCredentials: { enabled: true },
			clientIdMetadataDocuments: { allowedHosts: ['agents.example.com'] },
		};
		await handleApplication(scope);
		assert.ok(resources.oauth, 'OAuth resource should be registered');
	});

	it('should fail to start when clientCredentials is enabled on a cleartext remote issuer', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'http://app.example.com',
			clientCredentials: { enabled: true },
			clientIdMetadataDocuments: { allowedHosts: ['agents.example.com'] },
		};
		await assert.rejects(handleApplication(scope), /requires an https: mcp\.issuer/);
	});

	it('should start when clientCredentials is enabled on an http loopback issuer (development)', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'http://localhost:9926',
			clientCredentials: { enabled: true },
			clientIdMetadataDocuments: { allowedHosts: ['agents.example.com'] },
		};
		await handleApplication(scope);
	});

	it('should fail to start when mcp.issuer is schemeless', async () => {
		scope.options._config.mcp = { enabled: true, issuer: 'as.example.com' };
		await assert.rejects(handleApplication(scope), /mcp\.issuer must be an absolute http\(s\) origin/);
	});

	it('should fail to start when mcp.issuer includes a path', async () => {
		scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com/base' };
		await assert.rejects(handleApplication(scope), /mcp\.issuer must be an absolute http\(s\) origin/);
	});

	it('should fail to start when mcp.issuer includes a query string', async () => {
		scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com?q=1' };
		await assert.rejects(handleApplication(scope), /mcp\.issuer must be an absolute http\(s\) origin/);
	});

	it('should fail to start when mcp.issuer includes a fragment', async () => {
		scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com#frag' };
		await assert.rejects(handleApplication(scope), /mcp\.issuer must be an absolute http\(s\) origin/);
	});

	it('should fail to start when mcp.issuer embeds credentials', async () => {
		scope.options._config.mcp = { enabled: true, issuer: 'https://user:pass@app.example.com' };
		await assert.rejects(handleApplication(scope), /mcp\.issuer must be an absolute http\(s\) origin/);
	});

	it('should start when mcp is disabled regardless of issuer/resource', async () => {
		scope.options._config.mcp = { enabled: false };
		await handleApplication(scope);
		assert.ok(resources.oauth, 'OAuth resource should be registered');
	});

	it('should start when mcp is disabled even with an invalid issuer (master switch off)', async () => {
		// `enabled: false` must not run issuer-format validation — a stale/placeholder
		// issuer left in config should not block startup when the feature is off.
		scope.options._config.mcp = { enabled: false, issuer: 'as.example.com' };
		await handleApplication(scope);
		assert.ok(resources.oauth, 'OAuth resource should be registered');
	});

	it('should fail to start when an additional resource overlaps mcp.resource', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			additionalResources: [{ resource: 'https://app.example.com/mcp/app', clientIds: ['native-app'] }],
		};
		await assert.rejects(handleApplication(scope), /overlaps mcp\.resource/);
	});

	it('should start with additional resources and static clients, normalized', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			additionalResources: [{ resource: 'https://app.example.com/app', clientIds: 'native-app' }],
			staticClients: [{ clientId: 'native-app', redirectUris: 'https://app.example.com/app/oauth/callback' }],
		};
		await handleApplication(scope);
		const mcp = OAuthResource.mcpConfig;
		assert.deepEqual(mcp.additionalResources, [{ resource: 'https://app.example.com/app', clientIds: ['native-app'] }]);
		assert.deepEqual(mcp.staticClients, [
			{ clientId: 'native-app', redirectUris: ['https://app.example.com/app/oauth/callback'] },
		]);
	});

	it('should keep loading, and issue nothing for them, when an additional resource and its static client are unset', async () => {
		const names = ['OAUTH_TEST_UNSET_APP_RESOURCE', 'OAUTH_TEST_EMPTY_APP_REDIRECT_URI'];
		const saved = names.map((name) => process.env[name]);
		delete process.env.OAUTH_TEST_UNSET_APP_RESOURCE;
		process.env.OAUTH_TEST_EMPTY_APP_REDIRECT_URI = '';
		const warnings = [];
		scope.logger.warn = (...args) => warnings.push(args.join(' '));
		try {
			scope.options._config.mcp = {
				enabled: true,
				issuer: 'https://app.example.com',
				additionalResources: [{ resource: '${OAUTH_TEST_UNSET_APP_RESOURCE}', clientIds: ['native-app'] }],
				staticClients: [
					{ clientId: 'native-app', redirectUris: ['${OAUTH_TEST_EMPTY_APP_REDIRECT_URI}'] },
					{ clientId: 'unset-cli', redirectUris: '${OAUTH_TEST_UNSET_APP_RESOURCE}' },
				],
			};
			await handleApplication(scope);
		} finally {
			names.forEach((name, i) => (saved[i] === undefined ? delete process.env[name] : (process.env[name] = saved[i])));
		}
		assert.equal(lastResourceSet.resource, OAuthResource, 'the OAuth resource, not the error resource');
		assert.deepEqual(Object.keys(OAuthResource.providers), ['github'], 'social login still configured');
		const mcp = OAuthResource.mcpConfig;
		assert.deepEqual(mcp.additionalResources, []);
		assert.deepEqual(mcp.staticClients, []);
		assert.equal(findStaticClient('native-app', mcp), undefined);
		assert.equal(findProtectedResource('${OAUTH_TEST_UNSET_APP_RESOURCE}', undefined, mcp), undefined);
		const skipped = warnings.filter((line) => /is not set|has none set/.test(line));
		assert.equal(skipped.length, 3, skipped.join('\n'));
		assert.match(
			skipped[0],
			/additionalResources\[0\]\.resource is not set \(got "\$\{OAUTH_TEST_UNSET_APP_RESOURCE\}"\)/
		);
		assert.match(skipped[1], /staticClients\[0\]\.redirectUris has none set \(got \[""\]\).*"native-app"/);
		assert.match(skipped[2], /staticClients\[1\]\.redirectUris has none set.*"unset-cli"/);
	});

	it('should still fail to start on an additional resource or redirect URI that is set but malformed', async () => {
		for (const mcp of [
			{ additionalResources: [{ resource: 'app.example.com/app', clientIds: ['native-app'] }] },
			{ staticClients: [{ clientId: 'native-app', redirectUris: ['${UNSET_X}', 'http://app.example.com/cb'] }] },
		]) {
			scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com', ...mcp };
			await assert.rejects(handleApplication(scope), /resource must be an absolute|redirectUris/);
		}
	});

	it('should leave additional resources and static clients unvalidated while mcp is disabled', async () => {
		scope.options._config.mcp = { enabled: false, additionalResources: '${APP_RESOURCES}', staticClients: 42 };
		await handleApplication(scope);
		assert.ok(resources.oauth, 'OAuth resource should be registered');
	});

	it('should update configuration when options change', async () => {
		await handleApplication(scope);

		// Initial setup should have github provider
		let response = await resources.oauth.get('', { headers: {} });
		assert.ok(response.body || response.message, 'Should have initial response');

		// Change configuration
		scope.options._config = {
			debug: true, // Enable debug mode
			redirectUri: 'https://app.test.com/oauth',
			providers: {
				google: {
					// Switch to google provider
					provider: 'google',
					clientId: 'google-client-id',
					clientSecret: 'google-client-secret',
				},
			},
		};

		const startupSet = lastResourceSet;
		configChangeListeners[0]();

		await waitFor(() => lastResourceSet !== startupSet);
		assert.equal(lastResourceSet.name, 'oauth', 'OAuth resource should be updated');
		assert.equal(lastResourceSet.resource, OAuthResource);
		assert.deepEqual(lastResourceSet.exportTypes, { mcp: false }, 'reloaded resource excluded from native MCP (#281)');
		assert.deepEqual(Object.keys(OAuthResource.providers), ['google'], 'reload applied the new provider');
		assert.equal(OAuthResource.debugMode, true, 'reload applied debug mode');
	});

	it('should handle debug mode toggle', async () => {
		await handleApplication(scope);

		// Initially debug is false
		assert.equal(scope.options._config.debug, false, 'Debug should be false initially');

		// Enable debug mode
		scope.options._config = {
			...scope.options._config,
			debug: true,
		};

		const startupSet = lastResourceSet;
		configChangeListeners[0]();

		await waitFor(() => lastResourceSet !== startupSet);
		assert.equal(lastResourceSet.resource, OAuthResource);
		assert.deepEqual(lastResourceSet.exportTypes, { mcp: false }, 'reloaded resource excluded from native MCP (#281)');
		assert.equal(OAuthResource.debugMode, true, 'reload applied debug mode');
	});

	it('should handle provider removal and restoration', async () => {
		await handleApplication(scope);
		const previousResource = resources.oauth;

		// Remove all providers
		scope.options._config = {
			debug: false,
			providers: {},
		};

		// Trigger change event and wait for the resource to actually be replaced
		configChangeListeners[0]();
		await waitFor(() => resources.oauth !== previousResource);

		// Should set error resource when no providers
		assert.ok(resources.oauth, 'OAuth resource should still exist');
		const response = await resources.oauth.get();
		assert.equal(response.status, 503, 'Should return 503 when no providers configured');
		assert.ok(response.body.error.includes('No valid OAuth providers'), 'Should have appropriate error message');
		assert.deepEqual(lastResourceSet.exportTypes, { mcp: false }, 'fallback excluded from native MCP tools (#281)');

		const fallbackResource = resources.oauth;
		scope.options._config = {
			redirectUri: 'https://app.test.com/oauth',
			providers: { github: { provider: 'github', clientId: 'test-client-id', clientSecret: 'test-client-secret' } },
		};
		configChangeListeners[0]();
		await waitFor(() => resources.oauth !== fallbackResource);
		assert.equal(lastResourceSet.resource, OAuthResource);
		assert.deepEqual(lastResourceSet.exportTypes, { mcp: false }, 'restored provider excluded from native MCP');
	});

	it('should clear MCP config when a live reload drops all providers (fail closed)', async () => {
		// Start enabled with a valid provider so OAuthResource.mcpConfig is live.
		scope.options._config = {
			debug: false,
			redirectUri: 'https://app.test.com/oauth',
			providers: {
				github: { provider: 'github', clientId: 'test-client-id', clientSecret: 'test-client-secret' },
			},
			mcp: { enabled: true, issuer: 'https://app.example.com' },
		};
		await handleApplication(scope);
		assert.equal(OAuthResource.mcpConfig?.enabled, true, 'MCP config should be live while a provider is configured');
		const previousResource = resources.oauth;

		// Reload to zero providers — the plugin is no longer validly configured.
		scope.options._config = { debug: false, providers: {} };
		configChangeListeners[0]();
		await waitFor(() => resources.oauth !== previousResource);

		// Fail closed: the stale enabled MCP config must not survive, or withMCPAuth's
		// default getter (and the well-known handlers) would keep verifying tokens /
		// serving discovery against config the plugin no longer holds.
		assert.equal(
			OAuthResource.mcpConfig,
			undefined,
			'MCP config must be cleared on the zero-provider branch so the MCP surface fails closed'
		);
	});

	it('a live reload adding a newly-unconfigured provider does not drop the already-configured ones (#259)', async () => {
		await handleApplication(scope);
		assert.ok(OAuthResource.getProviders().github, 'github starts configured');

		let errorLogged = false;
		scope.logger.error = (msg) => {
			if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
		};
		let warnedAboutGoogle = false;
		scope.logger.warn = (msg) => {
			if (typeof msg === 'string' && msg.includes('google') && msg.includes('not configured')) {
				warnedAboutGoogle = true;
			}
		};

		// google's credentials come from unset env vars and it has no redirectUri anywhere
		// (moved to per-provider on github): a regression in ordering would reject this
		// reload instead of applying it with google skipped.
		delete process.env.OAUTH_TEST_RELOAD_GOOGLE_CLIENT_ID;
		delete process.env.OAUTH_TEST_RELOAD_GOOGLE_CLIENT_SECRET;
		scope.options._config = {
			debug: false,
			providers: {
				github: {
					provider: 'github',
					clientId: 'test-client-id',
					clientSecret: 'test-client-secret',
					redirectUri: 'https://app.test.com/oauth',
				},
				google: {
					provider: 'google',
					clientId: '${OAUTH_TEST_RELOAD_GOOGLE_CLIENT_ID}',
					clientSecret: '${OAUTH_TEST_RELOAD_GOOGLE_CLIENT_SECRET}',
				},
			},
		};
		configChangeListeners[0]();
		await waitFor(() => warnedAboutGoogle);

		assert.equal(errorLogged, false, 'the reload must not be rejected over the unconfigured provider');
		assert.ok(OAuthResource.getProviders().github, 'the already-configured provider survives the reload');
		assert.equal(OAuthResource.getProviders().google, undefined, 'the unconfigured provider is skipped');
	});

	it('a live reload adding a half-configured provider skips only that provider and applies the rest (#259)', async () => {
		await handleApplication(scope);
		assert.ok(OAuthResource.getProviders().github, 'github starts configured');

		let errorLogged = false;
		let errorLoggedAboutGoogle = false;
		scope.logger.error = (msg) => {
			if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
			if (typeof msg === 'string' && msg.includes('google') && msg.includes('half configured')) {
				errorLoggedAboutGoogle = true;
			}
		};

		// google has a clientId but no clientSecret anywhere: a regression that throws instead
		// of skipping would reject the whole reload, dropping github too.
		scope.options._config = {
			debug: false,
			providers: {
				github: {
					provider: 'github',
					clientId: 'test-client-id',
					clientSecret: 'test-client-secret',
					redirectUri: 'https://app.test.com/oauth',
				},
				google: {
					provider: 'google',
					clientId: 'google-client-id',
					redirectUri: 'https://app.test.com/oauth',
				},
			},
		};
		configChangeListeners[0]();
		await waitFor(() => errorLoggedAboutGoogle);

		assert.equal(errorLogged, false, 'the reload must not be rejected over the half-configured provider');
		assert.ok(OAuthResource.getProviders().github, 'the already-configured provider survives the reload');
		assert.equal(OAuthResource.getProviders().google, undefined, 'the half-configured provider is skipped');
	});

	it('a live reload with an unresolved DCR initialAccessToken placeholder is rejected and the previous config keeps serving (#240)', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			dynamicClientRegistration: { initialAccessToken: 'good-token' },
		};
		await handleApplication(scope);
		const previousMcpConfig = OAuthResource.mcpConfig;
		assert.equal(previousMcpConfig?.dynamicClientRegistration?.initialAccessToken, 'good-token');

		let errorLogged = false;
		scope.logger.error = (msg) => {
			if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
		};

		// Reload with an unresolved placeholder — must be rejected, not applied.
		scope.options._config = {
			...scope.options._config,
			mcp: {
				...scope.options._config.mcp,
				dynamicClientRegistration: { initialAccessToken: '${DCR_TOKEN}' },
			},
		};
		configChangeListeners[0]();
		await waitFor(() => errorLogged);

		assert.ok(errorLogged, 'the rejected reload should be logged');
		assert.equal(
			OAuthResource.mcpConfig,
			previousMcpConfig,
			'the previous mcp config must keep serving after a rejected reload'
		);
	});

	it('a live reload with an unresolved placeholder on an mcp boolean gate is rejected and the previous config keeps serving (#207)', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			refreshTokenRequiresOfflineAccess: true,
		};
		await handleApplication(scope);
		const previousMcpConfig = OAuthResource.mcpConfig;
		assert.equal(previousMcpConfig?.refreshTokenRequiresOfflineAccess, true);

		let errorLogged = false;
		scope.logger.error = (msg) => {
			if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
		};

		// Reload with an unresolved placeholder on the active gate — rejected.
		scope.options._config = {
			...scope.options._config,
			mcp: {
				...scope.options._config.mcp,
				refreshTokenRequiresOfflineAccess: '${OFFLINE_ACCESS_REQUIRED}',
			},
		};
		configChangeListeners[0]();
		await waitFor(() => errorLogged);

		assert.ok(errorLogged, 'the rejected reload should be logged');
		assert.equal(
			OAuthResource.mcpConfig,
			previousMcpConfig,
			'the previous mcp config must keep serving after a rejected reload'
		);
	});

	it('a live reload whose declared allowedRedirectUriHosts resolves empty is rejected and the previous config keeps serving (#249)', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			dynamicClientRegistration: { allowedRedirectUriHosts: ['trusted.example.com'] },
		};
		await handleApplication(scope);
		const previousMcpConfig = OAuthResource.mcpConfig;
		assert.deepEqual(previousMcpConfig?.dynamicClientRegistration?.allowedRedirectUriHosts, ['trusted.example.com']);

		let errorLogged = false;
		scope.logger.error = (msg) => {
			if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
		};

		// Reload with an unresolved env placeholder entry — must be rejected rather
		// than kept as a literal, unmatchable host.
		scope.options._config = {
			...scope.options._config,
			mcp: {
				...scope.options._config.mcp,
				dynamicClientRegistration: { allowedRedirectUriHosts: ['${REDIRECT_HOST_NOT_SET}'] },
			},
		};
		configChangeListeners[0]();
		await waitFor(() => errorLogged);

		assert.ok(errorLogged, 'the rejected reload should be logged');
		assert.equal(
			OAuthResource.mcpConfig,
			previousMcpConfig,
			'the previous mcp config must keep serving after a rejected reload'
		);
	});

	it('a live reload with DCR disabled still rejects an empty allowedRedirectUriHosts, because CIMD reads the same list (#249)', async () => {
		scope.options._config.mcp = {
			enabled: true,
			issuer: 'https://app.example.com',
			dynamicClientRegistration: { allowedRedirectUriHosts: ['trusted.example.com'] },
		};
		await handleApplication(scope);
		const previousMcpConfig = OAuthResource.mcpConfig;

		let errorLogged = false;
		scope.logger.error = (msg) => {
			if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
		};

		scope.options._config = {
			...scope.options._config,
			mcp: {
				...scope.options._config.mcp,
				dynamicClientRegistration: { enabled: false, allowedRedirectUriHosts: [''] },
			},
		};
		configChangeListeners[0]();
		await waitFor(() => errorLogged);

		assert.ok(errorLogged, 'the rejected reload should be logged');
		assert.equal(
			OAuthResource.mcpConfig,
			previousMcpConfig,
			'the previous mcp config must keep serving after a rejected reload'
		);
	});

	it('a reload that disables allowUnverifiedClaimInheritance applies immediately even when the same snapshot errors (#231 §5c)', async () => {
		scope.options._config.allowUnverifiedClaimInheritance = true;
		await handleApplication(scope);
		assert.equal(OAuthResource.allowUnverifiedClaimInheritance, true, 'escape hatch should start enabled');

		let errorLogged = false;
		scope.logger.error = (msg) => {
			if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
		};

		// This snapshot both disables the escape hatch AND has an unrelated
		// provider error ('mcp' is a reserved provider name) that makes
		// initializeProviders throw before providers/OAuthResource would
		// otherwise be updated. The escape-hatch flag must still land.
		scope.options._config = {
			...scope.options._config,
			allowUnverifiedClaimInheritance: false,
			providers: {
				...scope.options._config.providers,
				mcp: { provider: 'generic', clientId: 'x', clientSecret: 'y' },
			},
		};
		configChangeListeners[0]();
		await waitFor(() => errorLogged);

		assert.ok(errorLogged, 'the rejected reload should be logged');
		assert.equal(
			OAuthResource.allowUnverifiedClaimInheritance,
			false,
			'the escape hatch must be disabled immediately, not left at the stale enabled value'
		);
	});

	it('a reload that ENABLES allowUnverifiedClaimInheritance must NOT apply early when the same snapshot errors (fail-open guard)', async () => {
		// The mirror image of the test above: applying the new value early must be
		// safe in only one direction. If an enabling value landed immediately and
		// initializeProviders then threw, the OLD (still-serving) providers would
		// gain the escape hatch they never had — a rejected reload must change
		// nothing observable, not loosen trust for currently active providers.
		scope.options._config.allowUnverifiedClaimInheritance = false;
		await handleApplication(scope);
		assert.equal(OAuthResource.allowUnverifiedClaimInheritance, false, 'escape hatch should start disabled');

		let errorLogged = false;
		scope.logger.error = (msg) => {
			if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
		};

		scope.options._config = {
			...scope.options._config,
			allowUnverifiedClaimInheritance: true,
			providers: {
				...scope.options._config.providers,
				mcp: { provider: 'generic', clientId: 'x', clientSecret: 'y' },
			},
		};
		configChangeListeners[0]();
		await waitFor(() => errorLogged);

		assert.ok(errorLogged, 'the rejected reload should be logged');
		assert.equal(
			OAuthResource.allowUnverifiedClaimInheritance,
			false,
			'a rejected reload must not enable the escape hatch for the still-serving (old) providers'
		);
	});

	it('a successful reload still applies an ENABLING allowUnverifiedClaimInheritance value', async () => {
		scope.options._config.allowUnverifiedClaimInheritance = false;
		await handleApplication(scope);
		assert.equal(OAuthResource.allowUnverifiedClaimInheritance, false);

		scope.options._config = { ...scope.options._config, allowUnverifiedClaimInheritance: true };
		configChangeListeners[0]();
		await waitFor(() => OAuthResource.allowUnverifiedClaimInheritance === true);

		assert.equal(OAuthResource.allowUnverifiedClaimInheritance, true);
	});

	describe('postLoginRedirectOrigins (sign-in handoff allowlist)', () => {
		const A = 'https://*.app.dev.studio.example.com';
		const B = 'https://studio.example.com';
		const sources = () => OAuthResource.handoffOrigins.map((pattern) => pattern.source);
		const reservedProviderError = () => ({
			...scope.options._config.providers,
			mcp: { provider: 'generic', clientId: 'x', clientSecret: 'y' },
		});
		let errorLogged;
		beforeEach(() => {
			errorLogged = false;
			scope.logger.error = (msg) => {
				if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
			};
		});

		it('boots with an empty allowlist when unset, empty, or an unset ${VAR}', async () => {
			for (const value of [undefined, '', [], '${OAUTH_TEST_UNSET_HANDOFF_ORIGINS}']) {
				scope.options._config.postLoginRedirectOrigins = value;
				await handleApplication(scope);
				assert.deepEqual(sources(), [], String(value));
			}
		});

		it('boots with the parsed allowlist, and refuses to boot on an invalid entry', async () => {
			scope.options._config.postLoginRedirectOrigins = [A, B];
			await handleApplication(scope);
			assert.deepEqual(sources(), [A, B]);
			scope.options._config.postLoginRedirectOrigins = ['http://insecure.example.com'];
			await assert.rejects(handleApplication(scope), /postLoginRedirectOrigins/);
		});

		it('a narrowing reload applies immediately even when the same snapshot errors', async () => {
			scope.options._config.postLoginRedirectOrigins = [A, B];
			await handleApplication(scope);
			scope.options._config = {
				...scope.options._config,
				postLoginRedirectOrigins: [A],
				providers: reservedProviderError(),
			};
			configChangeListeners[0]();
			await waitFor(() => errorLogged);
			assert.deepEqual(sources(), [A], 'a removed origin must not stay live behind a rejected reload');
		});

		it('a widening reload does not apply when the same snapshot errors', async () => {
			scope.options._config.postLoginRedirectOrigins = [A];
			await handleApplication(scope);
			scope.options._config = {
				...scope.options._config,
				postLoginRedirectOrigins: [A, B],
				providers: reservedProviderError(),
			};
			configChangeListeners[0]();
			await waitFor(() => errorLogged);
			assert.deepEqual(sources(), [A]);
		});

		it('an invalid allowlist on reload empties the live list', async () => {
			scope.options._config.postLoginRedirectOrigins = [A];
			await handleApplication(scope);
			scope.options._config = { ...scope.options._config, postLoginRedirectOrigins: ['https://*.com'] };
			configChangeListeners[0]();
			await waitFor(() => errorLogged);
			assert.deepEqual(sources(), []);
		});

		it('an invalid allowlist cannot stop mcp.enabled: false in the same reload from applying', async () => {
			scope.options._config.mcp = { enabled: true, issuer: 'https://app.test.com' };
			await handleApplication(scope);
			assert.equal(OAuthResource.mcpConfig?.enabled, true);
			scope.options._config = {
				...scope.options._config,
				mcp: { enabled: false, issuer: 'https://app.test.com' },
				postLoginRedirectOrigins: ['http://insecure.example.com'],
			};
			configChangeListeners[0]();
			await waitFor(() => errorLogged);
			assert.equal(OAuthResource.mcpConfig?.enabled, false);
			assert.deepEqual(sources(), []);
		});

		it('a successful reload applies a widened allowlist', async () => {
			scope.options._config.postLoginRedirectOrigins = [A];
			await handleApplication(scope);
			scope.options._config = { ...scope.options._config, postLoginRedirectOrigins: `${A}, ${B}` };
			configChangeListeners[0]();
			await waitFor(() => sources().length === 2);
			assert.deepEqual(sources(), [A, B]);
		});
	});

	describe('reload ordering vs. a per-key OptionsWatcher merge', () => {
		// Harper's real OptionsWatcher#merge writes a multi-key edit into the
		// live config ONE KEY AT A TIME and emits 'change' synchronously after
		// each write — not once after the whole batch. This mock reproduces that
		// by mutating the SAME config object in place and invoking the change
		// listener after each mutation (rather than replacing `_config` wholesale
		// and firing the listener once, as the other reload tests above do).

		it('does not publish a half-applied snapshot from an intermediate key during the merge (reload ordering race)', async () => {
			scope.options._config.mcp = {
				enabled: true,
				issuer: 'https://app.example.com',
				dynamicClientRegistration: { enabled: false },
			};
			await handleApplication(scope);
			const previousMcpConfig = OAuthResource.mcpConfig;
			assert.equal(previousMcpConfig?.dynamicClientRegistration?.enabled, false);

			let errorLogged = false;
			scope.logger.error = (msg) => {
				if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
			};

			// Key 1: flips DCR on (no token configured yet). Taken alone this
			// snapshot is "valid" (DCR enabled, open registration) — without the
			// reload-ordering fix this is exactly the half-applied state that
			// gets read and published before key 2 lands.
			scope.options._config.mcp.dynamicClientRegistration.enabled = true;
			configChangeListeners[0]();
			// Key 2: sets an initialAccessToken that resolves to an unresolved
			// placeholder (the env var is unset) — the snapshot with BOTH keys
			// applied must fail closed instead.
			scope.options._config.mcp.dynamicClientRegistration.initialAccessToken = '${_TEST_UNSET_DCR_TOKEN}';
			configChangeListeners[0]();

			await waitFor(() => errorLogged);

			assert.ok(errorLogged, 'the rejected (placeholder) snapshot should be logged');
			assert.equal(
				OAuthResource.mcpConfig,
				previousMcpConfig,
				'the previous (DCR-disabled) config must keep serving — no half-applied open-DCR snapshot may ever be published'
			);
		});

		it('still applies once all keys of a valid multi-key edit have landed', async () => {
			scope.options._config.mcp = {
				enabled: true,
				issuer: 'https://app.example.com',
				dynamicClientRegistration: { enabled: false },
			};
			await handleApplication(scope);
			const previousMcpConfig = OAuthResource.mcpConfig;
			const previousResource = resources.oauth;

			scope.options._config.mcp.dynamicClientRegistration.enabled = true;
			configChangeListeners[0]();
			scope.options._config.mcp.dynamicClientRegistration.initialAccessToken = 'a-real-token';
			configChangeListeners[0]();

			await waitFor(() => resources.oauth !== previousResource);

			assert.notEqual(OAuthResource.mcpConfig, previousMcpConfig, 'the valid reload should have applied');
			assert.equal(OAuthResource.mcpConfig?.dynamicClientRegistration?.enabled, true);
			assert.equal(OAuthResource.mcpConfig?.dynamicClientRegistration?.initialAccessToken, 'a-real-token');
		});
	});

	it('should handle adding new provider', async () => {
		await handleApplication(scope);

		// Add azure provider
		scope.options._config = {
			debug: false,
			redirectUri: 'https://app.test.com/oauth',
			providers: {
				github: {
					provider: 'github',
					clientId: 'test-client-id',
					clientSecret: 'test-client-secret',
				},
				azure: {
					provider: 'azure',
					clientId: 'azure-client-id',
					clientSecret: 'azure-client-secret',
					tenant: 'common',
				},
			},
		};

		const startupSet = lastResourceSet;
		configChangeListeners[0]();

		await waitFor(() => lastResourceSet !== startupSet);
		assert.equal(lastResourceSet.name, 'oauth', 'OAuth resource should be updated');
		assert.equal(lastResourceSet.resource, OAuthResource);
		assert.deepEqual(lastResourceSet.exportTypes, { mcp: false }, 'reloaded resource excluded from native MCP (#281)');
		assert.deepEqual(
			Object.keys(OAuthResource.providers).sort(),
			['azure', 'github'],
			'reload applied the new provider'
		);
	});

	it('should handle config update errors gracefully', async () => {
		let errorLogged = false;
		scope.logger.error = (msg) => {
			if (msg.includes('Failed to update OAuth configuration') || msg.includes('Unexpected error')) {
				errorLogged = true;
			}
		};

		await handleApplication(scope);

		// Override getAll to throw an error
		scope.options.getAll = () => {
			throw new Error('Config error');
		};

		// Trigger change event
		configChangeListeners[0]();

		// Wait for the async error handling to actually complete
		await waitFor(() => errorLogged);

		// Should log error
		assert.ok(errorLogged, 'Should log config update errors');
	});

	it('should register HTTP middleware for session validation', async () => {
		let middlewareRegistered = false;
		scope.server.http = (middleware) => {
			middlewareRegistered = true;
			return middleware;
		};

		await handleApplication(scope);

		assert.ok(middlewareRegistered, 'Should register HTTP middleware');
	});

	it('should call close handler on scope close', async () => {
		let closeHandlerCalled = false;
		scope.logger.info = (msg) => {
			if (msg.includes('shutting down')) {
				closeHandlerCalled = true;
			}
		};

		await handleApplication(scope);

		// Trigger close event
		closeListeners[0]();

		assert.ok(closeHandlerCalled, 'Should call close handler');
	});

	it('should handle missing providers configuration', async () => {
		scope.options._config = {
			debug: false,
			// No providers key at all
		};

		await handleApplication(scope);

		// Should set error resource when providers missing
		assert.ok(resources.oauth, 'OAuth resource should exist');
		const response = await resources.oauth.get();
		assert.equal(response.status, 503, 'Should return 503 when providers missing');
		assert.deepEqual(lastResourceSet.exportTypes, { mcp: false }, 'fallback excluded from native MCP tools (#281)');
	});

	it('should handle invalid provider configuration', async () => {
		scope.options._config = {
			debug: false,
			redirectUri: 'https://app.test.com/oauth',
			providers: {
				invalid: {
					// Missing required fields
					provider: 'github',
					// No clientId or clientSecret
				},
			},
		};

		await handleApplication(scope);

		// Should set error resource when all providers are invalid
		assert.ok(resources.oauth, 'OAuth resource should exist');
		const response = await resources.oauth.get();
		assert.equal(response.status, 503, 'Should return 503 when all providers invalid');
	});

	// Harper v5's Scope type marks resources and server as optional, but the
	// Scope constructor always assigns them. handleApplication() guards against
	// the invariant being violated — these tests exercise the guard so any
	// future regression surfaces at startup rather than as scattered failures.
	it('should throw when scope.resources is missing', async () => {
		scope.resources = undefined;

		await assert.rejects(
			handleApplication(scope),
			(err) => /scope\.resources or scope\.server is unavailable/.test(err.message),
			'expected an error citing the missing scope field'
		);
	});

	it('should throw when scope.server is missing', async () => {
		scope.server = undefined;

		await assert.rejects(
			handleApplication(scope),
			(err) => /scope\.resources or scope\.server is unavailable/.test(err.message),
			'expected an error citing the missing scope field'
		);
	});

	describe('OIDC issuer discovery scheduling (#264)', () => {
		beforeEach(() => {
			_clearDiscoveryCache();
			_setDnsLookup(async () => [{ address: '93.184.216.34', family: 4 }]);
		});

		it('a reload rejected before publication (the reserved "mcp" provider name) starts no discovery', async () => {
			let fetchCount = 0;
			_setFetch(async () => {
				fetchCount++;
				throw new Error('must never fetch for a discarded reload');
			});

			await handleApplication(scope);

			let errorLogged = false;
			scope.logger.error = (msg) => {
				if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
			};

			scope.options._config = {
				debug: false,
				redirectUri: 'https://app.test.com/oauth',
				providers: {
					// A valid, issuer-less, https explicit-endpoint provider that would
					// otherwise be eligible for background discovery...
					'custom-idp': {
						provider: 'generic',
						clientId: 'c',
						clientSecret: 's',
						authorizationUrl: 'https://idp.example.com/authorize',
						tokenUrl: 'https://idp.example.com/token',
						userInfoUrl: 'https://idp.example.com/userinfo',
						jwksUri: 'https://idp.example.com/jwks',
					},
					// ...processed in the same providers map as a reserved name that
					// makes the whole build throw, before `providers` is ever published.
					'mcp': {
						provider: 'generic',
						clientId: 'c',
						clientSecret: 's',
					},
				},
			};
			configChangeListeners[0]();
			await waitFor(() => errorLogged);

			assert.ok(errorLogged, 'the rejected reload is logged');
			await new Promise((resolve) => setTimeout(resolve, 20));
			assert.equal(fetchCount, 0, 'no discovery fetch was ever attempted for the discarded reload');
		});

		it('a reload whose later log call throws still schedules discovery for the already-published registry', async () => {
			let fetchCount = 0;
			_setFetch(async () => {
				fetchCount++;
				return {
					ok: false,
					status: 404,
					headers: new Map([['content-type', 'application/json']]),
					body: {
						getReader: () => ({ read: async () => ({ done: true, value: undefined }), cancel: () => {} }),
					},
				};
			});

			scope.options._config.providers = {
				'custom-idp': {
					provider: 'generic',
					clientId: 'c',
					clientSecret: 's',
					authorizationUrl: 'https://idp.example.com/authorize',
					tokenUrl: 'https://idp.example.com/token',
					userInfoUrl: 'https://idp.example.com/userinfo',
					jwksUri: 'https://idp.example.com/jwks',
				},
			};
			await handleApplication(scope);
			const publishedProviders = OAuthResource.getProviders();
			assert.ok(publishedProviders['custom-idp'], 'the issuer-less provider is published on first boot');

			let errorLogged = false;
			scope.logger.error = (msg) => {
				if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
			};
			// Throws specifically on the LAST statement `updateConfiguration` can
			// reach (the debug-mode-change message) — well after the registry
			// swap (`Object.assign`) that this feature schedules discovery from.
			scope.logger.info = (msg) => {
				if (typeof msg === 'string' && msg.startsWith('OAuth debug mode')) {
					throw new Error('boom');
				}
			};

			// debug: true (changed from the initial false) is required to make
			// the debug-mode-change log line fire at all.
			scope.options._config = { ...scope.options._config, debug: true };
			configChangeListeners[0]();
			await waitFor(() => errorLogged);

			assert.ok(errorLogged, 'the reload is still reported as failed overall');
			// The registry swap (and therefore discovery scheduling) already
			// happened before the throwing log call — a later failure must not
			// suppress it.
			await waitFor(() => fetchCount > 0);
		});
	});

	describe('MCP core Bearer validator registration (#279)', () => {
		it('registers lazily when mcp.enabled is true, exercises live config, and disposes on disable, provider removal, or close', async () => {
			let registeredValidator = null;
			let registerCount = 0;
			let disposedCount = 0;
			const warnings = [];
			scope.logger.warn = (msg) => warnings.push(msg);
			scope.server.registerBearerValidator = (validator) => {
				registerCount++;
				registeredValidator = validator;
				return () => {
					disposedCount++;
				};
			};

			await handleApplication(scope);
			assert.equal(registeredValidator, null, 'must not register a bearer validator while mcp.enabled is off');

			const startupSet = lastResourceSet;
			scope.options._config = {
				...scope.options._config,
				mcp: { enabled: true, issuer: 'https://app.example.com' },
			};
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== startupSet);

			assert.equal(typeof registeredValidator, 'function', 'should register the MCP bearer validator when enabled');
			assert.equal(registerCount, 1);
			assert.equal(
				warnings.some((w) => typeof w === 'string' && w.includes('registerBearerValidator')),
				false,
				'should not warn when registerBearerValidator is present'
			);

			const firstEnabledSet = lastResourceSet;
			scope.options._config = {
				...scope.options._config,
				debug: true,
				mcp: { enabled: true, issuer: 'https://app.example.com' },
			};
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== firstEnabledSet);
			assert.equal(registerCount, 1, 'enabled -> enabled reload must not re-register the validator');
			assert.equal(disposedCount, 0);

			assert.equal(
				registeredValidator('opaque-token', { pathname: '/mcp', headers: { host: 'app.example.com' } }),
				undefined
			);

			const forgedOwnedToken = `a.${Buffer.from(JSON.stringify({ iss: 'https://app.example.com' })).toString('base64url')}.c`;
			assert.equal(
				registeredValidator(forgedOwnedToken, { pathname: '/SomeTable/1', headers: { host: 'app.example.com' } }),
				undefined,
				'off-path requests abstain synchronously so other validators on non-MCP routes can run'
			);
			await assert.rejects(
				registeredValidator(forgedOwnedToken, { pathname: '/mcp', headers: { host: 'app.example.com' } }),
				(err) => err.statusCode === 401
			);

			const enabledSet = lastResourceSet;
			scope.options._config = {
				...scope.options._config,
				mcp: { enabled: false, issuer: 'https://app.example.com' },
			};
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== enabledSet);
			assert.equal(disposedCount, 1, 'should dispose the bearer validator when mcp.enabled is disabled on reload');

			const disabledSet = lastResourceSet;
			scope.options._config = {
				...scope.options._config,
				mcp: { enabled: true, issuer: 'https://app.example.com' },
			};
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== disabledSet);
			assert.equal(registerCount, 2);

			const reenabledSet = lastResourceSet;
			const savedProviders = scope.options._config.providers;
			scope.options._config = {
				...scope.options._config,
				providers: {},
			};
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== reenabledSet);
			assert.equal(disposedCount, 2, 'should dispose the bearer validator when all providers are removed');

			const noProvidersSet = lastResourceSet;
			scope.options._config = {
				...scope.options._config,
				providers: savedProviders,
				mcp: { enabled: true, issuer: 'https://app.example.com' },
			};
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== noProvidersSet);
			assert.equal(registerCount, 3);

			closeListeners[0]();
			assert.equal(disposedCount, 3, 'should dispose the registered bearer validator on scope close');
		});

		it('warns once when mcp.enabled is true and scope.server.registerBearerValidator is missing', async () => {
			const warnings = [];
			scope.logger.warn = (msg) => {
				if (typeof msg === 'string' && msg.includes('registerBearerValidator')) {
					warnings.push(msg);
				}
			};
			scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com' };

			await handleApplication(scope);
			assert.equal(warnings.length, 1, 'should warn once at startup when registerBearerValidator is unavailable');

			const startupSet = lastResourceSet;
			scope.options._config = { ...scope.options._config, debug: true };
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== startupSet);
			assert.equal(warnings.length, 1, 'should not repeat the missing-hook warning on reload');
		});

		it('clears the disposer handle even when the disposer throws so a subsequent re-enable registers again', async () => {
			let registerCount = 0;
			let shouldThrowOnDispose = true;
			scope.server.registerBearerValidator = () => {
				registerCount++;
				return () => {
					if (shouldThrowOnDispose) {
						throw new Error('disposer failed');
					}
				};
			};
			scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com' };

			await handleApplication(scope);
			assert.equal(registerCount, 1);

			const startupSet = lastResourceSet;
			scope.options._config = {
				...scope.options._config,
				mcp: { enabled: false, issuer: 'https://app.example.com' },
			};
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== startupSet);

			shouldThrowOnDispose = false;
			const disabledSet = lastResourceSet;
			scope.options._config = {
				...scope.options._config,
				mcp: { enabled: true, issuer: 'https://app.example.com' },
			};
			configChangeListeners[0]();
			await waitFor(() => lastResourceSet !== disabledSet);
			assert.equal(registerCount, 2, 'should re-register on re-enable after a throwing disposer');
		});

		it('a reload that disables mcp.enabled disposes the bearer validator immediately even when the same snapshot errors', async () => {
			let disposedCount = 0;
			scope.server.registerBearerValidator = () => () => {
				disposedCount++;
			};
			scope.options._config.mcp = { enabled: true, issuer: 'https://app.example.com' };
			await handleApplication(scope);
			assert.equal(OAuthResource.mcpConfig?.enabled, true);

			let errorLogged = false;
			scope.logger.error = (msg) => {
				if (typeof msg === 'string' && msg.includes('Failed to update OAuth configuration')) errorLogged = true;
			};

			// Snapshot both disables mcp.enabled AND has a reserved 'mcp' provider name that throws in initializeProviders.
			scope.options._config = {
				...scope.options._config,
				mcp: { enabled: false, issuer: 'https://app.example.com' },
				providers: {
					...scope.options._config.providers,
					mcp: { provider: 'generic', clientId: 'x', clientSecret: 'y' },
				},
			};
			configChangeListeners[0]();
			await waitFor(() => errorLogged);

			assert.ok(errorLogged, 'the rejected reload should be logged');
			assert.equal(
				OAuthResource.mcpConfig?.enabled,
				false,
				'mcp.enabled must be disabled immediately on a disabling reload'
			);
			assert.equal(
				disposedCount,
				1,
				'bearer validator must be disposed immediately even when the reload snapshot errors'
			);
		});
	});
});
