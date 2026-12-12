/**
 * Harper OAuth Plugin
 *
 * Provides OAuth 2.0 authentication for Harper applications.
 * Supports any standard OAuth 2.0 provider through configuration.
 */

import {
	initializeProviders,
	expandEnvVar,
	expandEnvVarsDeep,
	extractPluginDefaults,
	normalizeMcpSecurityConfig,
	coerceConfigBoolean,
	collectDiscoveryTargets,
} from './lib/config.ts';
import { startIssuerDiscovery } from './lib/discovery.ts';
import { OAuthResource, toHttpResponse } from './lib/resource.ts';
import { validateAndRefreshSession } from './lib/sessionValidator.ts';
import { clearOAuthSession, SESSION_CLEAR_FAILED_HEADERS } from './lib/handlers.ts';
import { HookManager } from './lib/hookManager.ts';
import { DynamicProviderCache, DEFAULT_DYNAMIC_PROVIDER_CACHE_TTL_SECONDS } from './lib/dynamicProviderCache.ts';
import { registerWellKnownHandlers } from './lib/mcp/wellKnown.ts';
import { registerMCPBearerValidator } from './lib/mcp/bearerValidator.ts';
import { interactivePrivateKeyJwtEnabled } from './lib/mcp/clientAuthMethod.ts';
import { algFromPrivateKeyPem } from './lib/mcp/keyStore.ts';
import { normalizeAdditionalResources } from './lib/mcp/protectedResources.ts';
import { normalizeStaticClients } from './lib/mcp/staticClients.ts';
import { redactSecrets } from './lib/redact.ts';
import { normalizePostLoginRedirectOrigins, type OriginPattern } from './lib/loginHandoff.ts';
import type { Scope, OAuthPluginConfig, ProviderRegistry, OAuthHooks, OAuthProviderConfig } from './types.ts';

// Export HookManager class, OAuthResource class, and types
export { HookManager } from './lib/hookManager.ts';
export { OAuthResource } from './lib/resource.ts';
export { ResolveEmailError, AmbiguousEmailError, EmailLookupError } from './lib/resolveEmailError.ts';
export type {
	OAuthHooks,
	OAuthUser,
	OAuthAuthEvidence,
	EmailProvenance,
	EmailCandidate,
	TokenResponse,
	OnLoginResult,
	OnLoginResultOk,
	OnLoginResultDenied,
	OnLoginResultNeedsConfirmation,
} from './types.ts';

// Lets an application test its postLoginRedirectOrigins value with the plugin's own matcher
export { isAllowedPostLoginOrigin } from './lib/loginHandoff.ts';

// Export multi-tenant SSO support
export { TenantManager } from './lib/tenantManager.ts';
export type { TenantConfig, TenantRegistryEntry } from './lib/tenantManager.ts';

// Export validation utilities for secure tenant configuration
export {
	validateDomainSafety,
	validateDomainAllowlist,
	validateEmailDomain,
	validateTenantId,
	sanitizeTenantName,
	validateAzureTenantId,
} from './lib/providers/validation.ts';

// Export provider utilities
export { getProvider } from './lib/providers/index.ts';

// Export OAuth session validation wrapper
export { withOAuthValidation, getOAuthProviders } from './lib/withOAuthValidation.ts';
export type { OAuthValidationOptions } from './lib/withOAuthValidation.ts';

// Export MCP bearer-token guard (Stage 5) for app-owned MCP routes
export { withMCPAuth } from './lib/mcp/withMCPAuth.ts';
export type { WithMCPAuthOptions } from './lib/mcp/withMCPAuth.ts';
export type { MCPRequestClaims } from './types.ts';

function isHttpsOrLoopbackIssuer(issuer: string): boolean {
	const url = new URL(issuer);
	return (
		url.protocol === 'https:' ||
		url.hostname === 'localhost' ||
		url.hostname === '127.0.0.1' ||
		url.hostname === '[::1]'
	);
}

/**
 * Response for the session-validation middleware when an OAuth session invalidation couldn't
 * persist: retriable rather than served as either the stale identity or a cached denial.
 * This middleware is a raw `server.http` listener, not a Resource method, so nothing else
 * serializes its return value — `toHttpResponse` does that explicitly here (JSON body,
 * fresh headers object per call).
 */
function sessionClearFailedResponse() {
	return toHttpResponse({
		status: 503,
		headers: SESSION_CLEAR_FAILED_HEADERS,
		body: { error: 'session_invalidation_failed', message: 'Unable to validate session, please retry' },
	});
}

// Store hooks registered at module load time and active hookManager
let pendingHooks: OAuthHooks | null = null;
let activeHookManager: HookManager | null = null;

/**
 * Register OAuth hooks programmatically
 * Call this from your application code to register lifecycle hooks
 *
 * This can be called:
 * - At module load time (before the plugin initializes) - hooks will be queued
 * - After plugin initialization - hooks will be applied immediately
 *
 * NOTE: This registers hooks at the module level, shared across all instances
 * of the OAuth plugin. For most applications with a single OAuth plugin instance,
 * this is the simplest and recommended approach.
 *
 * @example
 * ```typescript
 * import { registerHooks } from '@harperfast/oauth';
 *
 * // Can be called at module load time or later
 * registerHooks({
 *   onLogin: async (oauthUser, tokenResponse, session, request, provider) => {
 *     console.log(`User logged in: ${oauthUser.username}`);
 *   }
 * });
 * ```
 */
export function registerHooks(hooks: OAuthHooks): void {
	if (activeHookManager) {
		// Plugin is already loaded - apply immediately
		activeHookManager.register(hooks);
	} else {
		// Plugin not loaded yet - queue for later
		pendingHooks = hooks;
	}
}

/**
 * Plugin entry point
 */
export async function handleApplication(scope: Scope): Promise<void> {
	const logger = scope.logger;

	// Harper v5's Scope type declares `resources` and `server` as optional,
	// but they are always assigned during Scope construction (Scope.ts:70-71).
	// Narrow once here so downstream code (including the nested
	// updateConfiguration closure) doesn't need optional chaining or
	// non-null assertions sprinkled throughout.
	if (!scope.resources || !scope.server) {
		throw new Error(
			'OAuth plugin: scope.resources or scope.server is unavailable. This indicates a Harper initialization problem.'
		);
	}
	const resources = scope.resources;
	const server = scope.server;

	let providers: ProviderRegistry = {};
	let debugMode = false;
	let isInitialized = false;
	let warnedMissingBearerValidator = false;
	let unregisterBearerValidator: (() => void) | undefined;
	let pluginDefaults: any = {}; // Store plugin defaults for dynamic provider resolution
	const dynamicProviderCache = new DynamicProviderCache(); // TTL cache for dynamically-resolved providers

	function disposeBearerValidator() {
		if (!unregisterBearerValidator) return;
		const dispose = unregisterBearerValidator;
		try {
			dispose();
		} catch (error) {
			logger?.error?.('Failed to unregister MCP bearer validator:', error);
		} finally {
			unregisterBearerValidator = undefined;
		}
	}

	// Create hookManager instance scoped to this application
	const hookManager = new HookManager(logger);

	// Set as active hookManager for late hook registration
	activeHookManager = hookManager;

	// Apply any hooks that were registered at module load time
	if (pendingHooks) {
		hookManager.register(pendingHooks);
		logger?.debug?.('Applied pending OAuth hooks');
		pendingHooks = null; // Clear pending hooks after applying
	}

	/**
	 * Update OAuth configuration when options change
	 */
	async function updateConfiguration() {
		const rawOptions = (scope.options.getAll() || {}) as OAuthPluginConfig;

		// Expand environment variables in plugin-level options
		const debugValue = expandEnvVar(rawOptions.debug);

		const options = { ...rawOptions, debug: debugValue };
		const previousDebugMode = debugMode;
		// Handle both boolean and string values (from environment variables)
		debugMode = options.debug === true || options.debug === 'true';

		// Log configuration update
		if (isInitialized) {
			logger?.info?.('OAuth configuration changed, updating providers...');
		} else {
			logger?.info?.('OAuth plugin loading with options:', JSON.stringify(redactSecrets(options), null, 2));
			isInitialized = true;
		}

		// Normalize the escape-hatch flag and, if disabling, apply it to the
		// static immediately — before any validation below that can throw (MCP
		// config, provider issuer checks, ...). A rejected reload must never
		// leave a stale `true` in effect just because the operator's disabling
		// snapshot also had an unrelated error. An *enabling* value is NOT
		// applied here: it must wait until the reload fully succeeds (via
		// OAuthResource.configure() below), so a rejected reload can never turn
		// the hatch on for the still-serving (old) providers.
		const allowUnverifiedClaimInheritance =
			coerceConfigBoolean(expandEnvVar(options.allowUnverifiedClaimInheritance)) ?? false;
		if (allowUnverifiedClaimInheritance) {
			logger?.warn?.(
				'OAuth: allowUnverifiedClaimInheritance is enabled — this restores legacy behavior that ' +
					'allows an unverified OAuth claim to inherit an existing Harper account role. ' +
					'This is a security regression; disable this setting unless you have a specific operational need.'
			);
		} else {
			OAuthResource.allowUnverifiedClaimInheritance = false;
		}

		// Apply a disabling `mcp.enabled` value immediately — before any MCP or
		// provider validation below can throw on an unrelated field in the same
		// snapshot — so an operator setting `mcp.enabled: false` always disposes
		// the bearer validator and disables MCP even if the reload is rejected.
		const rawMcpEnabled =
			options.mcp && typeof options.mcp === 'object' ? coerceConfigBoolean(expandEnvVar(options.mcp.enabled)) : false;
		if (rawMcpEnabled !== true) {
			if (OAuthResource.mcpConfig) {
				OAuthResource.mcpConfig = { ...OAuthResource.mcpConfig, enabled: false };
			}
			disposeBearerValidator();
		}

		// Sign-in handoff allowlist, after the MCP disable above so an invalid
		// value cannot stop that from applying. Like the escape hatch, a
		// narrowing applies at once (the live list drops to the patterns the new
		// snapshot keeps) and a widening only in configure() below, once the
		// whole reload succeeds. An invalid value empties the live list.
		let handoffOrigins: OriginPattern[];
		try {
			handoffOrigins = normalizePostLoginRedirectOrigins(options.postLoginRedirectOrigins, logger);
		} catch (error) {
			OAuthResource.handoffOrigins = [];
			throw error;
		}
		const keptSources = new Set(handoffOrigins.map((pattern) => pattern.source));
		OAuthResource.handoffOrigins = OAuthResource.handoffOrigins.filter((pattern) => keptSources.has(pattern.source));

		// Build the MCP config block up front so we can fail fast on an unsafe
		// combination before mutating any provider state. expandEnvVarsDeep so
		// sensitive leaves (mcp.dynamicClientRegistration.initialAccessToken) and
		// a pinned issuer/resource support ${ENV_VAR}.
		const mcpConfig = options.mcp ? expandEnvVarsDeep(options.mcp) : undefined;
		// Normalize documented booleans (totally — coerce or drop-with-warning)
		// and allowedHosts BEFORE any `enabled` check, so an env-expanded "false"
		// or an unresolved "${FLAG}" placeholder can't leave a gate string-truthy,
		// and a scalar allowedHosts can't become substring matching.
		if (mcpConfig) normalizeMcpSecurityConfig(mcpConfig, logger);
		if (mcpConfig?.enabled && !mcpConfig.issuer) {
			// Without a pinned issuer, resolveIssuer() (wellKnown.ts) derives it from
			// the client-controlled Host header — and resolveResource() defaults to
			// `<issuer>/mcp`, so the `aud` bound into the minted code floats with it.
			// That lets a client influence the advertised `iss` and the audience —
			// audience confusion once Stage 4 issues tokens. A pinned issuer anchors
			// both; `resource` may still be overridden explicitly. A pinned `resource`
			// alone is NOT sufficient — it leaves `iss` Host-derived. See docs/configuration.md.
			throw new Error(
				'OAuth MCP is enabled but mcp.issuer is not set. ' +
					'Pin it explicitly (e.g. mcp.issuer: "https://your-host") so the issuer and ' +
					'token audience are not derived from the client-controlled Host header.'
			);
		}
		// Only validate the issuer when MCP is enabled — `enabled: false` is a master
		// switch that disables the whole feature, so a stale/placeholder issuer left in
		// config must not block startup (and the value is never used downstream when off).
		if (mcpConfig?.enabled && mcpConfig.issuer) {
			// Validate that the issuer is an absolute http(s) origin.
			// resolveIssuer() strips trailing slashes and the value is used verbatim in
			// JWT `iss` claims and as a prefix for every endpoint URL (e.g.
			// `${issuer}/oauth/mcp/authorize`). A schemeless or path-bearing value
			// produces malformed/unparseable URLs downstream — reject it at startup.
			// Parse once and check every constraint together: a valid origin has an
			// http(s) scheme and nothing beyond an optional trailing slash (no path,
			// query, or fragment).
			let validOrigin = false;
			try {
				const parsedIssuer = new URL(mcpConfig.issuer);
				const pathWithoutTrailingSlash = parsedIssuer.pathname.replace(/\/+$/, '');
				validOrigin =
					(parsedIssuer.protocol === 'http:' || parsedIssuer.protocol === 'https:') &&
					pathWithoutTrailingSlash === '' &&
					parsedIssuer.search === '' &&
					parsedIssuer.hash === '' &&
					// Embedded credentials (user:pass@host) are not part of an origin and
					// would leak into `iss` / endpoint URLs — reject them.
					parsedIssuer.username === '' &&
					parsedIssuer.password === '';
			} catch {
				// Unparseable URL — validOrigin stays false.
			}
			if (!validOrigin) {
				const redactedIssuer = String(mcpConfig.issuer).replace(/(\/\/)[^/@]+@/g, '$1<redacted>@');
				throw new Error(
					`mcp.issuer must be an absolute http(s) origin like "https://your-host" (got: "${redactedIssuer}")`
				);
			}
		}
		if (typeof mcpConfig?.resource === 'string' && mcpConfig.resource.trim() === '') {
			delete mcpConfig.resource;
		}
		if (mcpConfig?.enabled && mcpConfig.resource !== undefined) {
			let validResource = false;
			if (typeof mcpConfig.resource === 'string') {
				try {
					const parsedResource = new URL(mcpConfig.resource);
					validResource =
						(parsedResource.protocol === 'http:' || parsedResource.protocol === 'https:') &&
						parsedResource.search === '' &&
						parsedResource.hash === '' &&
						parsedResource.username === '' &&
						parsedResource.password === '';
				} catch {
					validResource = false;
				}
			}
			if (!validResource) {
				const redactedResource = String(mcpConfig.resource).replace(/(\/\/)[^/@]+@/g, '$1<redacted>@');
				throw new Error(
					`mcp.resource must be an absolute http(s) URL without query, fragment, or credentials (got: "${redactedResource}")`
				);
			}
		}
		if (mcpConfig?.enabled) {
			normalizeAdditionalResources(mcpConfig, logger);
			normalizeStaticClients(mcpConfig, logger);
		}
		// client_credentials mints tokens for headless agents with no human in
		// the loop, so its prerequisites are startup errors, not runtime 4xxs:
		// the CIMD allowlist must be pinned (hosting a reachable metadata
		// document must never suffice to mint tokens — #159 design update) and
		// CIMD resolution must be on (DCR never registers private_key_jwt
		// clients, so without CIMD the grant could authenticate no one).
		if (mcpConfig?.enabled && mcpConfig.clientCredentials?.enabled === true) {
			const allowedHosts = mcpConfig.clientIdMetadataDocuments?.allowedHosts;
			if (!Array.isArray(allowedHosts) || allowedHosts.length === 0) {
				throw new Error(
					'mcp.clientCredentials.enabled requires a non-empty mcp.clientIdMetadataDocuments.allowedHosts ' +
						'allowlist — pin the hosts that may serve agent metadata documents.'
				);
			}
			if (mcpConfig.clientIdMetadataDocuments?.enabled === false) {
				throw new Error(
					'mcp.clientCredentials.enabled requires CIMD resolution ' +
						'(mcp.clientIdMetadataDocuments.enabled must not be false).'
				);
			}
			// The token endpoint carries signed assertions in and bearer tokens
			// out — RFC 6749 §3.2 requires TLS. An http: issuer is tolerated for
			// the interactive flows (the __Host- consent cookie fails safe there),
			// but this grant has no such self-protection, so a cleartext remote
			// AS is a startup error. Loopback stays allowed for local development.
			// (mcp.issuer is guaranteed present and origin-validated by the
			// mcp.enabled checks above, which throw before this block runs.)
			if (!isHttpsOrLoopbackIssuer(mcpConfig.issuer!)) {
				throw new Error(
					'mcp.clientCredentials.enabled requires an https: mcp.issuer (the token endpoint must be TLS ' +
						'per RFC 6749 §3.2); http: is only permitted for loopback development issuers.'
				);
			}
		}
		// Interactive private_key_jwt (advertised to every CIMD client once
		// enabled) carries signed assertions to the token endpoint: it needs
		// CIMD resolution and, like client_credentials, a TLS issuer outside
		// loopback development.
		if (mcpConfig?.enabled && interactivePrivateKeyJwtEnabled(mcpConfig)) {
			if (mcpConfig.clientIdMetadataDocuments?.enabled === false) {
				throw new Error(
					'mcp.clientIdMetadataDocuments.privateKeyJwt.enabled requires CIMD resolution ' +
						'(mcp.clientIdMetadataDocuments.enabled must not be false).'
				);
			}
			if (!isHttpsOrLoopbackIssuer(mcpConfig.issuer!)) {
				throw new Error(
					'mcp.clientIdMetadataDocuments.privateKeyJwt.enabled requires an https: mcp.issuer; http: is only ' +
						'permitted for loopback development issuers.'
				);
			}
		}
		// Warn when the operator sets both a pinned key and a rotation interval —
		// pin wins and rotation is silently skipped, which could surprise them.
		if (mcpConfig?.signingKeyPem && mcpConfig?.keyRotationInterval) {
			logger?.warn?.(
				'MCP: mcp.signingKeyPem and mcp.keyRotationInterval are both set. ' +
					'The pinned key takes precedence — key rotation is disabled. ' +
					'Remove mcp.keyRotationInterval if you intend to use a fixed key.'
			);
		}
		// An unrecognized signingAlgorithm silently resolves to the RS256 default
		// (resolveConfiguredAlg) — warn so a typo ("es256") isn't a mystery.
		if (
			mcpConfig?.signingAlgorithm &&
			mcpConfig.signingAlgorithm !== 'RS256' &&
			mcpConfig.signingAlgorithm !== 'ES256'
		) {
			logger?.warn?.(
				`MCP: mcp.signingAlgorithm "${mcpConfig.signingAlgorithm}" is not supported (use "RS256" or "ES256"); ` +
					'falling back to RS256 for generated keys.'
			);
		}
		// A pinned key's algorithm comes from its key material; warn when
		// mcp.signingAlgorithm disagrees so the operator isn't surprised the
		// config value is ignored. normalizeMcpSecurityConfig (above) already
		// threw (when mcp.enabled) if signingKeyPem was declared but empty/unparseable; a
		// present value here is guaranteed to parse.
		if (mcpConfig?.signingKeyPem) {
			// Validation only runs when mcp.enabled is true, so a disabled block
			// can still carry an unparseable pin here; never let this advisory
			// check crash startup.
			let pinnedAlg: string | undefined;
			try {
				pinnedAlg = algFromPrivateKeyPem(mcpConfig.signingKeyPem);
			} catch {
				pinnedAlg = undefined;
			}
			if (pinnedAlg && mcpConfig.signingAlgorithm && pinnedAlg !== mcpConfig.signingAlgorithm) {
				logger?.warn?.(
					`MCP: mcp.signingAlgorithm is "${mcpConfig.signingAlgorithm}" but the pinned mcp.signingKeyPem ` +
						`is a ${pinnedAlg} key. The pinned key's algorithm (${pinnedAlg}) is used.`
				);
			}
		}

		// Re-initialize providers from new configuration
		// Clear existing providers and repopulate (don't reassign to preserve closure reference)
		const newProviders = initializeProviders(options, logger);
		Object.keys(providers).forEach((key) => delete providers[key]);
		Object.assign(providers, newProviders);

		// Schedule OIDC discovery (#264) right after this registry goes live —
		// see src/lib/DESIGN.md for why this exact placement matters. try/catch
		// is defense in depth only; neither call below throws by design.
		try {
			for (const target of collectDiscoveryTargets(providers)) {
				startIssuerDiscovery(target.authorizationUrl, target.jwksUri, target.tokenUrl, target.providerName, logger);
			}
		} catch (error) {
			logger?.error?.('OAuth: failed to schedule OIDC issuer discovery:', error);
		}

		// Extract plugin defaults for dynamic provider resolution
		pluginDefaults = extractPluginDefaults(options);

		// Update dynamic provider cache TTL (clears stale entries on config change).
		// Defaults to a bounded TTL rather than forever so disabled/rotated
		// dynamic providers stop being served without a restart (see #105).
		dynamicProviderCache.updateTTL(options.cacheDynamicProviders ?? DEFAULT_DYNAMIC_PROVIDER_CACHE_TTL_SECONDS);

		// Update the resource with new providers
		const sessionLoginOnly = Boolean(mcpConfig?.enabled && mcpConfig.sessionLogin);
		if (Object.keys(providers).length === 0 && !sessionLoginOnly) {
			// No valid providers configured - register a simple error resource.
			// Fail closed: clear the MCP config static too. OAuthResource.configure()
			// (the only other writer) runs only in the else branch, so without this a
			// live reload that drops all providers would leave the PREVIOUS mcpConfig in
			// place — and withMCPAuth's default getter (and the well-known handlers) read
			// that static, so they'd keep verifying tokens / serving discovery against
			// stale config after the plugin is no longer validly configured.
			OAuthResource.mcpConfig = undefined;
			OAuthResource.allowUnverifiedClaimInheritance = false;
			OAuthResource.handoffOrigins = [];
			disposeBearerValidator();
			resources.set(
				'oauth',
				{
					async get() {
						return {
							status: 503,
							body: {
								error: 'No valid OAuth providers configured',
								message: 'Please check your OAuth configuration',
								example: options.providers
									? 'Check that all required fields are provided'
									: {
											providers: {
												github: {
													provider: 'github',
													clientId: '${OAUTH_GITHUB_CLIENT_ID}',
													clientSecret: '${OAUTH_GITHUB_CLIENT_SECRET}',
												},
											},
										},
							},
						};
					},
				},
				{ mcp: false }
			);
		} else {
			// Configure the OAuth resource with providers and settings.
			// mcpConfig was built and validated above.
			OAuthResource.configure(
				providers,
				debugMode,
				hookManager,
				pluginDefaults,
				logger,
				dynamicProviderCache,
				mcpConfig,
				allowUnverifiedClaimInheritance,
				handoffOrigins
			);

			// Register the OAuth resource class
			resources.set('oauth', OAuthResource, { mcp: false });
			if (handoffOrigins.length > 0) {
				logger?.info?.(
					`OAuth: sign-in may be handed off to ${handoffOrigins.map((pattern) => pattern.source).join(', ')} ` +
						'(postLoginRedirectOrigins); those origins also need credentialed CORS (http.corsAccessList)'
				);
			}

			if (mcpConfig?.enabled) {
				if (!unregisterBearerValidator) {
					let registerFailed = false;
					try {
						unregisterBearerValidator = registerMCPBearerValidator(server, () => OAuthResource.mcpConfig, {
							logger,
						});
					} catch (error) {
						registerFailed = true;
						logger?.error?.('Failed to register MCP bearer validator:', error);
					}
					if (!unregisterBearerValidator && !registerFailed && !warnedMissingBearerValidator) {
						logger?.warn?.(
							'MCP: scope.server.registerBearerValidator (or harper.credentialRejectionError) is not available in this Harper version; ' +
								"plugin-issued MCP bearer tokens will not authenticate Harper's native /mcp endpoint " +
								'(upgrade Harper to a version with server.registerBearerValidator, or guard a custom route with withMCPAuth).'
						);
						warnedMissingBearerValidator = true;
					}
				}
			} else {
				disposeBearerValidator();
			}

			// Log all configured providers
			logger?.info?.('OAuth plugin ready:', {
				providers: Object.entries(providers).map(([name, data]) => ({
					name,
					type: data.config.provider,
					redirectUri: data.config.redirectUri,
				})),
			});
		}

		// Log debug mode change if it changed
		if (isInitialized && previousDebugMode !== debugMode) {
			logger?.info?.(`OAuth debug mode ${debugMode ? 'enabled' : 'disabled'}`);
		}
	}

	// Register HTTP middleware for automatic OAuth session validation
	// This runs on every HTTP request after authentication but before REST
	server.http?.(async (request: any, next: (req: any) => any) => {
		// Only process requests with sessions that have OAuth data
		if (!request.session?.oauth) {
			return next(request);
		}

		// Get the provider config ID for this OAuth session
		// Use providerConfigId (new) or fall back to provider (old) for backwards compatibility
		const providerConfigId = request.session.oauth.providerConfigId || request.session.oauth.provider;
		let providerData = providers[providerConfigId] ?? dynamicProviderCache.get(providerConfigId);

		// If still not found, try to resolve via hook — unless a recent attempt
		// for this exact provider already failed on an invalid Azure issuer pin
		// (HarperFast/oauth#264/#271): skip straight to treating this session
		// the same as "provider not found" below (logging it out) rather than
		// re-running the hook and rebuilding the config only to re-throw the
		// same AzureIssuerBindingError on every request carrying this session.
		// The cache lookup itself is gated on `!providerData` first — it's
		// dynamic-resolution-only state, and must not cost every OAuth-session
		// request a Map lookup on the already-resolved (static or cached) path.
		const cachedAzurePinFailure = !providerData ? dynamicProviderCache.getAzurePinFailure(providerConfigId) : undefined;
		if (cachedAzurePinFailure) {
			// Advisory only, and deliberately NOT error level: the cause was
			// already logged at error level once, when recorded below — logging
			// it again on every cached hit for every request of this session
			// during the cooldown is exactly the log flood this cache exists to
			// avoid.
			logger?.debug?.(
				`OAuth provider '${providerConfigId}' (dynamic resolution, session validation) still has an invalid ` +
					`Azure issuer pin (cooling down, not re-resolving): ${cachedAzurePinFailure}`
			);
		} else if (!providerData && hookManager?.hasHook('onResolveProvider')) {
			try {
				logger?.debug?.(
					`Provider config "${providerConfigId}" not in registry or cache, attempting dynamic resolution`
				);

				const hookConfig = await hookManager.callResolveProvider(providerConfigId, logger);

				if (hookConfig) {
					const { OAuthProvider } = await import('./lib/OAuthProvider.ts');
					const { buildProviderConfig } = await import('./lib/config.ts');
					const { AzureIssuerBindingError } = await import('./lib/azureIssuer.ts');

					const dedupedLogger = dynamicProviderCache.wrapLoggerForDynamicResolution(providerConfigId, logger);
					let config: OAuthProviderConfig | undefined;
					try {
						config = buildProviderConfig(hookConfig, providerConfigId, pluginDefaults, false, dedupedLogger);
					} catch (buildError) {
						if (buildError instanceof AzureIssuerBindingError) {
							dynamicProviderCache.recordAzurePinFailure(providerConfigId, buildError.message);
							logger?.error?.(
								`OAuth provider '${providerConfigId}' (dynamic resolution, session validation) has an invalid ` +
									`Azure issuer pin: ${buildError.message}`
							);
							config = undefined;
						} else {
							throw buildError;
						}
					}

					if (config) {
						const provider = new OAuthProvider(config, logger);
						providerData = { provider, config };
						logger?.info?.(`Dynamically resolved provider for session validation: ${providerConfigId}`);
						dynamicProviderCache.set(providerConfigId, providerData);
						dynamicProviderCache.clearAzurePinFailure(providerConfigId);
					}
				}
			} catch (error) {
				logger?.error?.(
					`Error resolving provider ${providerConfigId} for session:`,
					error instanceof Error ? error.message : String(error)
				);
			}
		}

		if (!providerData) {
			logger?.warn?.(`OAuth provider config '${providerConfigId}' not found, logging out user`);
			// Provider no longer exists - complete logout.
			const cleared = await clearOAuthSession(request.session, logger);
			if (!cleared) return sessionClearFailedResponse();
			return next(request);
		}

		// Validate and refresh session automatically
		const validation = await validateAndRefreshSession(request, providerData.provider, logger, hookManager);

		if (!validation.valid) {
			// Session is no longer valid (already cleaned up by validator)
			logger?.debug?.(`OAuth session invalidated: ${validation.error}`);
			if (validation.clearFailed) {
				// The invalidation didn't fully go through, so Harper's already-resolved
				// request.user may still be the old identity — deny rather than continue to next().
				return sessionClearFailedResponse();
			}
		} else if (validation.refreshed) {
			logger?.debug?.(`OAuth token auto-refreshed for ${providerConfigId}`);
		}

		// Continue with the request (session updated if refreshed)
		return next(request);
	});

	// Concurrency control for configuration updates
	let updating = false;
	let pendingUpdate = false;

	/**
	 * Run configuration update with concurrency protection
	 */
	const runUpdate = async () => {
		if (updating) {
			pendingUpdate = true;
			return;
		}

		updating = true;
		try {
			// OptionsWatcher's merge emits 'change' per key, synchronously, before a
			// multi-key edit finishes landing — without this macrotask yield,
			// getAll() could read a half-applied snapshot. Boot's call bypasses
			// runUpdate entirely, so this doesn't delay startup.
			await new Promise((resolve) => setImmediate(resolve));
			// Loop while holding the guard so the last snapshot wins. Catch per-iteration
			// (not around the loop): a throwing intermediate snapshot must not abort before
			// a queued final snapshot applies — otherwise a reload disabling the escape
			// hatch is dropped if an earlier snapshot in the same batch throws.
			do {
				pendingUpdate = false;
				try {
					await updateConfiguration();
				} catch (error) {
					logger?.error?.('Failed to update OAuth configuration:', error);
				}
			} while (pendingUpdate);
		} finally {
			updating = false;
		}
	};

	// Initial configuration (errors propagate to plugin loader)
	await updateConfiguration();

	// Register MCP well-known metadata endpoints once. The handlers read the
	// current mcpConfig from OAuthResource at request time, so live config
	// changes apply without re-registering routes (Harper's server.http does
	// not support deregistration).
	registerWellKnownHandlers(server, () => OAuthResource.mcpConfig, logger);

	// Watch for configuration changes (errors caught internally)
	scope.options.on('change', () => {
		runUpdate().catch((error) => {
			logger?.error?.('Unexpected error in OAuth config update:', error);
		});
	});

	// Clean up on scope close
	scope.on('close', () => {
		disposeBearerValidator();
		logger?.info?.('OAuth plugin shutting down');
	});
}
