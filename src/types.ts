/**
 * OAuth Plugin Type Definitions
 */

import type { IncomingMessage } from 'node:http';
import type { Scope, User, RequestTarget } from 'harper';

// ============================================================================
// OAuth Plugin Types
// ============================================================================

/**
 * OAuth Plugin Configuration
 * Runtime configuration for the OAuth plugin
 */
export interface OAuthPluginConfig {
	/** Enable debug mode to expose additional endpoints and information (can be boolean or string from env var) */
	debug?: boolean | string;
	/** OAuth provider configurations */
	providers?: Record<string, any>;
	/** Default redirect URI for all providers */
	redirectUri?: string;
	/** Default post-login redirect path */
	postLoginRedirect?: string;
	/** Default OAuth scopes */
	scope?: string;
	/** Default username claim path */
	usernameClaim?: string;
	/** Default role assignment */
	defaultRole?: string;
	/** Lifecycle hooks */
	hooks?: OAuthHooks;
	/** Cache providers resolved via onResolveProvider hook. true = forever, false = never, number = TTL in seconds. Default: 300s (bounded, so disabled/rotated providers stop being served without a restart). */
	cacheDynamicProviders?: boolean | number;
	/** MCP OAuth flow configuration (RFC 9728 PRM, RFC 7591 DCR, RFC 8707 audience binding) */
	mcp?: MCPConfig;
	/**
	 * When true, restores the pre-2.6 behavior: an OAuth claim that matches an
	 * existing Harper account username inherits that account's role even when the
	 * claim is not verified or comes from a reassignable IdP claim (e.g. GitHub
	 * `login`). Off by default; enabling this is a security regression. Accepts
	 * booleans and "true"/"false" env-expanded strings; env-string "false" does
	 * NOT enable this flag.
	 */
	allowUnverifiedClaimInheritance?: boolean;
	/**
	 * Origins a login's absolute `redirect` may name, as `https://host` or
	 * `https://*.example.com` (one label) entries: a YAML list or a comma/
	 * whitespace-separated string, `${ENV_VAR}`-expandable. The provider
	 * callback stays on `redirectUri`, then hands the finished sign-in to that
	 * origin with a one-time code the page redeems at `POST /oauth/handoff`.
	 * Empty, absent, or an unset `${VAR}` = no handoff (absolute redirects are
	 * reduced to their path, as always).
	 */
	postLoginRedirectOrigins?: string | string[];
}

// ============================================================================
// MCP OAuth Types (RFCs 7591, 8707, 9728; MCP authorization spec 2025-06-18)
// ============================================================================

/**
 * MCP OAuth Configuration
 *
 * Opt-in configuration for serving the MCP authorization-server flow alongside
 * the existing human-OAuth (relying party) flow.
 */
export interface MCPConfig {
	/** Master switch for MCP OAuth endpoints */
	enabled?: boolean;
	/**
	 * Canonical resource URI advertised in PRM and validated as the `aud` claim
	 * on issued tokens (RFC 8707). Defaults to `<request-origin>/mcp` when unset.
	 */
	resource?: string;
	/**
	 * Protected resources besides `resource`, each on its own path and limited to the clients it
	 * lists. Normalized at load into a frozen list of canonical http(s) URIs with non-root,
	 * non-overlapping paths: replace the list to change a resource; a `clientIds` list may be edited in place.
	 */
	additionalResources?: readonly MCPAdditionalResourceConfig[];
	/** First-party public clients registered in configuration; resolved ahead of CIMD and DCR. */
	staticClients?: MCPStaticClientConfig[];
	/**
	 * Authorization-server issuer URI advertised in AS metadata. Defaults to
	 * the request origin (scheme + host) when unset.
	 */
	issuer?: string;
	/**
	 * Subset of upstream providers eligible to complete the MCP auth flow.
	 * v1 requires exactly one effective provider — if the list (or, when
	 * unset, the full provider registry) resolves to 0 or >1 candidates,
	 * /oauth/mcp/authorize returns a configuration error. Multi-provider
	 * chooser UI is v1.1.
	 */
	providers?: string[];
	/**
	 * Dynamic Client Registration settings (RFC 7591). PRESENCE of this block
	 * enables the /oauth/mcp/register endpoint; omitting it entirely leaves DCR
	 * disabled (the endpoint 404s and metadata omits `registration_endpoint`).
	 * Before #182 an absent block meant open, ungated registration.
	 */
	dynamicClientRegistration?: MCPDynamicClientRegistrationConfig;
	/**
	 * JWT signing algorithm for generated access-token signing keys: "RS256"
	 * (default, universally interoperable) or "ES256" (EC P-256). Changing this
	 * on a running deployment rotates in a new key under the new algorithm
	 * (once the current key is at least 5 minutes old — an age floor that
	 * keeps nodes with briefly-disagreeing configs during a rolling rollout
	 * from rotating against each other; prefer updating all nodes together);
	 * previous keys stay in the JWKS until retired, so outstanding tokens keep
	 * verifying. Ignored when `signingKeyPem` is set — a pinned key's algorithm
	 * is derived from its key material. EdDSA is not supported (jsonwebtoken
	 * cannot emit it; see #127). Default: "RS256".
	 */
	signingAlgorithm?: 'RS256' | 'ES256';
	/**
	 * PEM-encoded private key (PKCS#8; RSA or EC P-256) to sign access tokens
	 * with — the signing algorithm is derived from the key type. When
	 * set, it is persisted to the keys table on first use instead of generating
	 * one — operators provide the same key on every node for deterministic,
	 * race-free key material. When unset, a keypair is generated on first boot.
	 *
	 * Mutually exclusive with `keyRotationInterval`: pin wins; if both are set a
	 * warning is logged and rotation is skipped.
	 */
	signingKeyPem?: string;
	/**
	 * Signing-key rotation interval in seconds. When set and > 0, a new
	 * keypair is lazily generated (at token mint time) whenever the newest key's
	 * age exceeds this value. All public keys remain in the JWKS until their
	 * access tokens can no longer be valid (2× accessTokenTtl after a newer key
	 * supersedes them). Default: 0 (rotation disabled).
	 *
	 * Mutually exclusive with `signingKeyPem`: pin wins. If both are set a
	 * warning is logged at startup and rotation is silently skipped.
	 */
	keyRotationInterval?: number;
	/**
	 * Authorize MCP clients through the host application's own Harper cookie session instead of an
	 * upstream provider (docs/mcp-oauth.md "Signing in with the application's session"). While set,
	 * `providers` is not consulted for MCP flows.
	 */
	sessionLogin?: MCPSessionLoginConfig;
	/** Access-token lifetime in seconds. Default: 3600 (1h). */
	accessTokenTtl?: number;
	/** Refresh-token (family) lifetime in seconds. Default: 2592000 (30d). */
	refreshTokenTtl?: number;
	/**
	 * When true, the authorization_code exchange only issues a refresh token
	 * when the granted scope includes `offline_access` (the SEP-2207
	 * OIDC-flavored opt-in). Default: false — any client whose registered
	 * grant_types include refresh_token receives one, since most MCP clients
	 * never request offline_access and withholding refresh tokens would force
	 * re-auth every accessTokenTtl. Flipping this on does not revoke existing
	 * refresh-token families.
	 */
	refreshTokenRequiresOfflineAccess?: boolean;
	/**
	 * Client ID Metadata Document (CIMD) resolution settings.
	 * CIMD is enabled by default when `mcp.enabled: true`. Override here
	 * to opt out or restrict which hosts may be used as CIMD client_ids.
	 */
	clientIdMetadataDocuments?: MCPClientIdMetadataDocumentsConfig;
	/**
	 * RFC 7523 client_credentials grant for headless agents (#159/#162).
	 * Explicit opt-in — disabled unless `enabled: true`, and requires a
	 * non-empty `clientIdMetadataDocuments.allowedHosts` allowlist (enforced
	 * at startup): hosting a reachable metadata document must never suffice
	 * to mint tokens.
	 */
	clientCredentials?: MCPClientCredentialsConfig;
}

export interface MCPAdditionalResourceConfig {
	/** Canonical resource URI: the `aud` of its tokens and the `resource` clients request. */
	readonly resource: string;
	/** The only clients that may obtain tokens for this resource. */
	readonly clientIds: string[];
}

/** An entry of `mcp.staticClients`: a public client (PKCE, no secret). */
export interface MCPStaticClientConfig {
	clientId: string;
	/** https, or http on a loopback host; matched like a registered client's. */
	redirectUris: string[];
	/** Shown on the consent page. */
	clientName?: string;
}

/** Configuration for the RFC 7523 client_credentials grant (#162). */
export interface MCPClientCredentialsConfig {
	/** Enable the grant. Default: false (explicit opt-in). */
	enabled?: boolean;
	/**
	 * Access-token lifetime in seconds for this grant. Default: 300 (5 min) —
	 * agents re-mint on 401; no refresh token is ever issued.
	 */
	accessTokenTtl?: number;
	/**
	 * Issuance rate limit in requests/minute per client_id (per node — see
	 * rateLimit.ts). Default: 30. `false` or `0` disables the limiter;
	 * non-finite/non-positive values fall back to the default. Over-limit
	 * requests get 429 + `error: "slow_down"` + `Retry-After`.
	 */
	rateLimit?: number | false;
	/**
	 * Keep accepting the token-endpoint URL as an assertion `aud` for this
	 * grant, alongside the issuer. Default: true, so existing agents keep
	 * working while their signers move to the issuer; set false to accept the
	 * issuer only (RFC 7523bis).
	 */
	acceptTokenEndpointAudience?: boolean;
}

/**
 * Dynamic Client Registration configuration (RFC 7591)
 *
 * Defaults to enabled because Claude Desktop, Cursor, and mcp-remote all
 * register at runtime with no pre-baked client_id. Restricting registration
 * is opt-in via initialAccessToken or allowedRedirectUriHosts.
 */
export interface MCPDynamicClientRegistrationConfig {
	/**
	 * Enable the /register endpoint. Default when this block is present: true.
	 * (DCR as a whole is enabled by the presence of the block — see
	 * `MCPConfig.dynamicClientRegistration`; `enabled: false` disables it while
	 * keeping the block around.)
	 */
	enabled?: boolean;
	/**
	 * If set, registration requests must present `Authorization: Bearer <token>`
	 * matching this value. Default: open registration per RFC 7591 — a
	 * once-per-process warning is logged when DCR runs ungated.
	 */
	initialAccessToken?: string;
	/**
	 * If set, redirect_uris hosts must match an entry in this list. localhost
	 * is always allowed for native clients per RFC 8252. Default: unrestricted.
	 */
	allowedRedirectUriHosts?: string[];
}

/**
 * MCP client metadata (RFC 7591 §2)
 *
 * Request body shape for POST /oauth/mcp/register. Fields with defaults are
 * optional in the request and populated by the registration handler.
 */
export interface MCPClientMetadata {
	/**
	 * Allowed redirect URIs (exact-match validated on /authorize). Required
	 * for redirect-based grants (enforced at registration/resolution);
	 * absent on client_credentials-only CIMD clients, which have no
	 * redirect surface (RFC 7591 §2 requires it only for redirect flows).
	 */
	redirect_uris?: string[];
	client_name?: string;
	client_uri?: string;
	logo_uri?: string;
	scope?: string;
	contacts?: string[];
	/** Default: ["authorization_code", "refresh_token"] */
	grant_types?: string[];
	/** Default: ["code"] */
	response_types?: string[];
	/** Default: "none" (public clients). Other values: "client_secret_basic", "client_secret_post". */
	token_endpoint_auth_method?: string;
	/** "web" (default) or "native" */
	application_type?: string;
	software_id?: string;
	software_version?: string;
	/**
	 * Public Ed25519 JWK Set for private_key_jwt client authentication.
	 * Present only on client_credentials CIMD clients (#161); validated at
	 * resolution (OKP/Ed25519, public keys only, bounded count).
	 */
	jwks?: { keys: Record<string, unknown>[] };
	/**
	 * URL of the client's JWK Set (interactive CIMD clients only). Its location
	 * policy is checked on every use; see clientKeySet.ts.
	 */
	jwks_uri?: string;
}

/**
 * An interactive CIMD client's declared token-endpoint authentication, as
 * parsed from its document (internal; see clientAuthMethod.ts).
 */
export interface MCPCimdAuthDeclaration {
	/** Declared methods, in document order: the plural list, else the singular value, else ["none"]. */
	declared: string[];
	/** The singular `token_endpoint_auth_method` (the client's preference), when present. */
	preferred?: string;
	/** The document's `token_endpoint_auth_signing_alg`, when present and supported. */
	signingAlg?: 'RS256' | 'ES256' | 'EdDSA';
	/** Why the pinned signing algorithm cannot be used, when it is unsupported. */
	signingAlgIssue?: string;
	/** Why the inline `jwks` cannot be used (configuration-independent), when it cannot. */
	keyIssue?: string;
}

/**
 * MCP client record as returned from /register and stored in the
 * harper_oauth_mcp_clients table.
 */
export interface MCPClientRecord extends MCPClientMetadata {
	/** Server-issued client identifier */
	client_id: string;
	/** Server-issued secret (only for confidential clients) */
	client_secret?: string;
	/** Unix timestamp (seconds) when the client was registered */
	client_id_issued_at: number;
	/** Unix timestamp (seconds) when client_secret expires; 0 = never */
	client_secret_expires_at?: number;
	/**
	 * Set to true on records resolved from a Client ID Metadata Document
	 * (not persisted in Harper). Callers use this to decide whether to show
	 * the CIMD interstitial confirmation page.
	 * @internal
	 */
	_cimd?: boolean;
	/**
	 * Declared token-endpoint authentication of an interactive CIMD client
	 * (not persisted). The permitted method is computed from it per request.
	 * @internal
	 */
	_cimdAuth?: MCPCimdAuthDeclaration;
}

/**
 * Configuration for Client ID Metadata Document (CIMD) resolution.
 *
 * CIMD is enabled by default when `mcp.enabled: true`. Set `enabled: false`
 * to opt out; set `allowedHosts` to restrict which hosts may be used as
 * CIMD client_ids.
 */
export interface MCPClientIdMetadataDocumentsConfig {
	/**
	 * Enable CIMD resolution. Default: true when `mcp.enabled`.
	 * Set to false to accept only DCR-registered clients.
	 */
	enabled?: boolean;
	/**
	 * Allowlist of hostnames permitted as CIMD client_id URLs. When set,
	 * only these hosts (plus their HTTPS URLs with non-root paths) are
	 * resolved; all other URL client_ids are rejected with `invalid_client`.
	 * When unset, any externally reachable HTTPS host is accepted (subject
	 * to SSRF guards).
	 */
	allowedHosts?: string[];
	/** Fetch timeout in milliseconds. Default: 5000. */
	fetchTimeoutMs?: number;
	/** Maximum document size in bytes. Default: 65536 (64 KB). Also bounds fetched `jwks_uri` documents. */
	maxDocumentBytes?: number;
	/** `private_key_jwt` for interactive CIMD clients. See docs/mcp-oauth.md. */
	privateKeyJwt?: MCPCimdPrivateKeyJwtConfig;
}

/**
 * `private_key_jwt` settings for interactive CIMD clients.
 */
export interface MCPCimdPrivateKeyJwtConfig {
	/**
	 * Advertise `private_key_jwt` (and the interactive signing algorithms) in
	 * the authorization server metadata. Default: false; set true to opt in.
	 * An interactive CIMD client with usable keys selects it when it is the sole
	 * available method, or when both it and `none` remain without a singular
	 * preference for `none`; only a client selected for `private_key_jwt` must
	 * present a verified assertion. Set false to omit this advertisement when
	 * the client_credentials grant is off. When that grant is on, it already
	 * advertises `private_key_jwt` and keeps interactive verification active
	 * even if this setting is false.
	 */
	enabled?: boolean;
	/**
	 * Additional https origins (beyond the client ID's own origin) from which a
	 * `jwks_uri` may be fetched. Normalized at startup to exact origins.
	 */
	jwksUriAllowedOrigins?: string[];
	/**
	 * Opt-in, expiring interoperability exception: also accept the advertised
	 * token-endpoint URL as a client assertion's sole `aud` for the listed
	 * interactive CIMD client IDs (authorization_code and refresh_token only),
	 * when their keys come from the client ID's own origin. Departs from
	 * RFC 7523bis; see docs/mcp-oauth.md.
	 */
	tokenEndpointAudience?: {
		/** Exact CIMD client IDs (https URLs) eligible for the exception. */
		clientIds: string[];
		/** When the exception stops applying: an ISO 8601 date-time, normalized at startup to epoch ms. */
		expiresAt: string | number;
	};
}

/**
 * MCP authorization-request state carried through the upstream IdP round-trip.
 *
 * Stored inside the CSRF token (which the upstream provider echoes back as
 * `state`); the callback handler reads this back to determine whether to mint
 * an MCP authorization code (this object present) or fall through to the
 * standard human-session flow (this object absent).
 */
export interface MCPAuthorizeState {
	/** DCR client_id from /oauth/mcp/authorize */
	clientId: string;
	/** RFC 8707 canonical resource URI */
	resource: string;
	/** PKCE challenge (RFC 7636); verified at /oauth/mcp/token */
	codeChallenge: string;
	/** PKCE method — only "S256" supported (OAuth 2.1 §7.5.2) */
	codeChallengeMethod: 'S256';
	/** Exact redirect_uri the MCP client wants the code delivered to */
	redirectUri: string;
	/** Requested scope, space-separated (may be empty) */
	scope?: string;
	/** Original `state` parameter from the MCP client; echoed verbatim on redirect */
	clientState?: string;
	/**
	 * MCP browser binding: SHA-256 (base64url) of the stable `__Host-oauth_browser`
	 * cookie set when the authorize flow is initiated. Set on EVERY
	 * /oauth/mcp/authorize flow. /oauth/mcp/confirm (CIMD) and the upstream OAuth
	 * callback (all flows) require the caller's cookie to hash-match before
	 * proceeding; the callback fails closed on an MCP state that lacks it (see
	 * lib/mcp/consentBinding.ts and handlers.ts).
	 */
	browserNonceHash?: string;
	/**
	 * The token-endpoint authentication method permitted for this client when
	 * authorization began. Carried into the authorization code and the refresh
	 * family; a flow state without it predates the binding and is rejected at
	 * the callback.
	 */
	clientAuthMethod?: string;
}

/**
 * MCP authorization code record (table `mcp_auth_codes`, `expiration: 300`).
 *
 * One-time use: /oauth/mcp/token (Stage 4) reads-then-deletes.
 */
export interface MCPAuthCodeRecord {
	code: string;
	client_id: string;
	user: string;
	resource: string;
	code_challenge: string;
	code_challenge_method: string;
	redirect_uri: string;
	scope?: string;
	/**
	 * Token-endpoint authentication method bound at authorization; the
	 * exchange must use exactly this method. A code without it predates the
	 * binding and is rejected.
	 */
	client_auth_method?: string;
}

/**
 * MCP JWT signing key record (table `harper_oauth_mcp_keys`).
 *
 * The private half never leaves the server; only the public half is published
 * at /.well-known/jwks.json. `kid` is surfaced in the JWT header so verifiers
 * can select the right key.
 */
export interface MCPSigningKeyRecord {
	kid: string;
	alg: string;
	public_key_pem: string;
	private_key_pem: string;
	created_at: number;
}

/**
 * Public-facing subset of MCPSigningKeyRecord returned by `getAllPublicKeys`.
 * The private key is stripped before JWKS publication and token verification
 * so private key material never escapes the key store's internal boundaries.
 */
export type MCPPublicKeyRecord = Omit<MCPSigningKeyRecord, 'private_key_pem'>;

/**
 * MCP refresh-token family record (table `mcp_refresh_families`).
 *
 * The opaque token issued to the client is `<family_id>.<secret>`; only the
 * SHA-256 hash of the full value is persisted (`current_token_hash`). Rotation
 * overwrites the hash; replay of a superseded token (hash mismatch) sets
 * `revoked`, which invalidates the whole family.
 *
 * Provenance (#229) is carried by `family_id` itself (see FAMILY_ID_PREFIX in
 * refreshTokenStore.ts) rather than a separate field: rotation reuses the id,
 * so a marker there survives any version's rotation write, while a mutable
 * field does not. A family minted before this version has a bare-UUID id and
 * is rejected + retired on its next refresh — lazy, per-family migration, no
 * startup sweep.
 */
export interface MCPRefreshFamilyRecord {
	family_id: string;
	current_token_hash: string;
	revoked: boolean;
	client_id: string;
	user: string;
	resource: string;
	scope?: string;
	expires_at: number;
	/**
	 * Token-endpoint authentication method bound to this family (copied from
	 * the authorization code). Present on bound families (`p2-` ids); every
	 * refresh must use exactly this method.
	 */
	client_auth_method?: string;
}

/**
 * MCP client-assertion replay-guard record (table `mcp_assertion_jtis`).
 *
 * `id` is sha256(client_id, jti) — see assertionJtiStore.ts for the keying
 * and accepted-race notes. Each row carries an explicit expiry covering its
 * assertion's accepted validity window.
 */
export interface MCPAssertionJtiRecord {
	id: string;
	client_id: string;
	/** Epoch ms; mirrors the row's per-record expiry (assertion exp + margin). */
	expires_at?: number;
	/** Harper-assigned (epoch ms) via @createdTime; never written by the app. */
	created_at?: number;
}

/**
 * Structured `onLogin` result — lets the hook control the login outcome (#174).
 *
 * Backward compatible: a hook may still return a plain object (session
 * enrichment, `user` override) or nothing at all — both behave as `ok`.
 * Only `status: 'denied'` and `status: 'needs_confirmation'` change behavior.
 */
export interface OnLoginResultOk {
	/**
	 * 'ok' (stripped before the session merge) — but typed as string because
	 * any value other than 'denied'/'needs_confirmation' keeps the legacy
	 * behavior: it is plain session data and the login proceeds.
	 */
	status?: string;
	/** Harper system username to bind the session (and MCP auth codes) to */
	user?: string;
	/** Additional keys are merged into the session (legacy enrich behavior) */
	[key: string]: any;
}

/**
 * Do NOT establish a session. The browser is sent to `redirect` when given,
 * otherwise to the standard error redirect with `error=access_denied`.
 */
export interface OnLoginResultDenied {
	status: 'denied';
	/**
	 * Short machine-readable reason, surfaced as the `reason` query param on
	 * the error redirect — and, in MCP flows, echoed verbatim to the MCP
	 * client as `error_description`. Use a terse code (e.g. 'not_provisioned'),
	 * never internal details.
	 */
	error?: string;
	/** Where to send the browser instead of the standard error redirect. May be an absolute http(s) URL. */
	redirect?: string;
}

/**
 * Do NOT establish a session yet — the user must complete a step first
 * (e.g. onboarding or confirmation). The browser is sent to `redirect`.
 */
export interface OnLoginResultNeedsConfirmation {
	status: 'needs_confirmation';
	/** Where to send the browser to complete the pending step. May be an absolute http(s) URL. */
	redirect: string;
}

export type OnLoginResult = OnLoginResultOk | OnLoginResultDenied | OnLoginResultNeedsConfirmation;

/**
 * One email address as reported by a provider's authenticated, multi-email fetch
 * (currently GitHub's `/user/emails`). `verified` is the provider's own flag — see
 * {@link OAuthHooks.onResolveEmail}, which may only resolve to a candidate where this
 * is `true`.
 */
export interface EmailCandidate {
	readonly email: string;
	readonly verified: boolean;
	readonly primary: boolean;
	/** Whether this is the provider's public profile address (GitHub's `/user` `email` field) —
	 *  lets a hook reconstruct the plugin's own default (profile if set, else `primary`). */
	readonly profile: boolean;
}

/**
 * OAuth Lifecycle Hooks
 * Callbacks invoked at key points in the OAuth flow
 */
export interface OAuthHooks {
	/**
	 * Resolve OAuth provider configuration dynamically
	 *
	 * Called when a provider is not found in the static registry.
	 * Allows applications to implement multi-tenant OAuth by
	 * returning provider configurations based on naming conventions.
	 *
	 * Example: Provider name "okta-org_abc123" can be parsed to load
	 * organization-specific Okta configuration from database.
	 *
	 * @param providerName - Provider name from URL path (e.g., "okta-org_abc123")
	 * @param logger - Optional logger instance
	 * @returns Provider configuration or null if not found
	 * @throws Error if resolution fails (returns 500 to client)
	 *
	 * Security Requirements:
	 * - MUST validate tenant ID format before database lookup
	 * - MUST validate domain safety (SSRF protection)
	 * - MUST validate provider-specific configuration
	 * - MUST NOT return configurations for disabled/inactive tenants
	 * - SHOULD log all resolution attempts for audit trail
	 *
	 * @example
	 * ```typescript
	 * onResolveProvider: async (providerName, logger) => {
	 *   // Parse provider name: "okta-org_abc123" → ["okta", "org_abc123"]
	 *   const match = providerName.match(/^(okta|azure|auth0)-(.+)$/);
	 *   if (!match) return null;
	 *
	 *   const [, provider, tenantId] = match;
	 *
	 *   // Validate tenant ID format
	 *   validateTenantId(tenantId);
	 *
	 *   // Query database for tenant config
	 *   const org = await Organization.get(tenantId, context);
	 *   if (!org?.oauthConfig?.enabled) return null;
	 *
	 *   // Build and return provider config
	 *   return buildProviderConfig(org.oauthConfig, provider);
	 * }
	 * ```
	 */
	onResolveProvider?: (providerName: string, logger?: Logger) => Promise<OAuthProviderConfig | null>;

	/**
	 * Called after successful OAuth login, before session is finalized
	 * Use this to provision users, assign roles, etc.
	 *
	 * The return value controls the login outcome (#174):
	 * - `{ status: 'ok', user, ...data }`, a plain object, or nothing —
	 *   establish the session (extra keys are merged into it)
	 * - `{ status: 'denied', error?, redirect? }` — do NOT establish a session;
	 *   the browser is sent to `redirect`, or to the standard error redirect
	 *   with `error=access_denied` (and `reason` from `error`)
	 * - `{ status: 'needs_confirmation', redirect }` — do NOT establish a
	 *   session yet; the browser is sent to `redirect` to finish a step first
	 *
	 * A THROWN error does not gate the login — it is caught and logged and the
	 * flow proceeds as if the hook returned nothing (hooks must not break the
	 * OAuth flow). Deliberate gating is expressed via the return value.
	 *
	 * @param oauthUser - The OAuth user information
	 * @param tokenResponse - The token response from the provider
	 * @param session - The current session object
	 * @param request - The HTTP request object
	 * @param provider - The provider name (e.g., 'github', 'google')
	 * @returns Login outcome, or data to merge into the session
	 */
	onLogin?: (
		oauthUser: OAuthUser,
		tokenResponse: TokenResponse,
		session: any,
		request: any,
		provider: string
	) => Promise<OnLoginResult | void>;

	/**
	 * Choose which of several provider-reported emails becomes the login identity (#228).
	 * Called only when the provider's authenticated email fetch succeeded (currently
	 * GitHub's `/user/emails`); `candidates` is every address it returned, verified or not,
	 * so the hook can see the full picture (e.g. to prompt for or prefer a specific domain).
	 *
	 * Return the chosen address, or `null`/`undefined` for "no preference" — the plugin falls
	 * through to its own built-in default: under `usernameClaim: 'email'`, that's an
	 * existing-account match (and its own possible refusal) before the original
	 * profile-email-or-primary policy; under any other `usernameClaim` it's that original
	 * policy directly. See `docs/configuration.md`'s "GitHub: default email when there are
	 * several verified addresses" section.
	 *
	 * SECURITY: the returned address MUST be one of `candidates` with `verified === true`.
	 * The plugin enforces this independently of the hook — an address that isn't a verified
	 * candidate, or any other invalid result, is treated as a hook failure, which **fails the
	 * login** (does not fall back to the default): falling back silently could establish a
	 * session for a different account than the one the hook was trying to reach. A thrown
	 * error, or a hook that does not settle within 5 seconds, fails the login the same way —
	 * all three reject with `ResolveEmailError`. (The built-in default this hook falls through
	 * to on `null`/`undefined` can separately reject with `AmbiguousEmailError` or
	 * `EmailLookupError` — this hook cannot prevent that, only pick a specific address.)
	 * `candidates` is an immutable snapshot; mutating it has no effect on validation.
	 *
	 * @param candidates - Every email the provider's authenticated fetch returned
	 * @param provider - The provider name (e.g., 'github')
	 * @param signal - Aborted when the 5-second deadline is reached. Cooperative: pass it
	 *   to your own `fetch`/query so a timed-out lookup actually stops, rather than
	 *   continuing to hold a connection after the login has already failed.
	 * @returns The chosen (verified) address, or `null`/`undefined` to defer to the built-in default
	 */
	onResolveEmail?: (
		candidates: readonly EmailCandidate[],
		provider: string,
		signal: AbortSignal
	) => Promise<string | null | undefined>;

	/**
	 * Called before logout, before session is cleared
	 * Use this to clean up user-specific data
	 * @param session - The current session object
	 * @param request - The HTTP request object
	 */
	onLogout?: (session: any, request: any) => Promise<void>;

	/**
	 * Called after token refresh completes
	 * @param session - The updated session with new tokens
	 * @param refreshed - Whether tokens were actually refreshed
	 * @param request - The HTTP request object (may be undefined for background refresh)
	 */
	onTokenRefresh?: (session: any, refreshed: boolean, request?: any) => Promise<void>;

	/**
	 * Decide whether the signed-in user may authorize an MCP client in `mcp.sessionLogin` mode.
	 * Called when the consent page renders (`phase: 'consent'`, to name the account and refuse early)
	 * and again on approval (`phase: 'approve'`, authoritative). Only `{ allow: true }` allows;
	 * anything else, a throw, or no answer within 5 seconds refuses. `signal` aborts when the plugin
	 * stops waiting; cancellation is cooperative, so a hook that ignores it keeps running. Must not have
	 * side effects that matter if it runs twice.
	 */
	onMCPSessionAuthorize?: (input: MCPSessionAuthorizeInput, request: any) => Promise<MCPSessionAuthorizeResult>;

	/**
	 * Called after an MCP access or refresh token is minted, before the response
	 * is returned. Use for rate-limiting by client_id, usage attribution,
	 * pushing to a queue, etc.
	 *
	 * Failure is caught and logged — a throwing hook NEVER blocks token issuance
	 * (fire-and-forget contract).
	 *
	 * SECURITY: the `event` is sanitized — it carries only the `jti` (token
	 * identifier, safe to log), never the access/refresh token strings. The
	 * `request` is NOT sanitized: on the refresh path its body carries the
	 * refresh_token the client presented, so do not log `request` wholesale.
	 *
	 * @param event - Identifies the token issued: type, client_id, sub, aud, scope, jti
	 * @param request - The HTTP request that triggered issuance (typed as any for
	 *   Harper version independence). NOT sanitized — see SECURITY above.
	 */
	onMCPTokenIssued?: (
		event: {
			/** 'access' = authorization_code; 'client_credentials' = headless agent grant (sub is the client, not a user). */
			type: 'access' | 'refresh' | 'client_credentials';
			client_id: string;
			sub: string;
			aud: string;
			scope?: string;
			jti: string;
		},
		request: any
	) => Promise<void>;
}

/** `mcp.sessionLogin`: same-origin paths, each containing `{returnTo}` exactly once. */
export interface MCPSessionLoginConfig {
	/** Where a signed-out user signs in; `{returnTo}` becomes the URL-encoded authorize request. */
	loginUrl: string;
	/** Optional link on the consent page to sign in as someone else. */
	switchAccountUrl?: string;
}

export interface MCPSessionAuthorizeInput {
	/** Harper username of the cookie session */
	user: string;
	clientId: string;
	clientName?: string;
	/** The protected resource the client asked for (the `aud` of the tokens it will receive). */
	resource: string;
	scope?: string;
	phase: 'consent' | 'approve';
	signal: AbortSignal;
}

export type MCPSessionAuthorizeResult = { allow: true; displayName?: string } | { allow: false; description?: string };

/**
 * OAuth Provider Configuration
 * Configuration options for an OAuth 2.0/OIDC provider
 */
export interface OAuthProviderConfig {
	/** Provider identifier (e.g., 'github', 'google', 'azure') */
	provider: string;
	clientId: string;
	clientSecret: string;
	authorizationUrl: string;
	tokenUrl: string;
	userInfoUrl: string;
	redirectUri?: string;
	/** OAuth scopes to request (space-separated) */
	scope?: string;
	/** JWKS URI for ID token validation (OIDC only) */
	jwksUri?: string | null;
	/** Expected token issuer(s) for validation (OIDC only). An array accepts any
	 *  of several valid issuer strings (e.g. Google's https and bare forms). */
	issuer?: string | string[] | null;
	/** Claim to use as username (dot notation supported for nested) */
	usernameClaim?: string;
	/** Claim containing user's email address */
	emailClaim?: string;
	/** Claim containing user's display name */
	nameClaim?: string;
	/** Claim containing user's role/group membership */
	roleClaim?: string;
	/** Default role if not found in claims */
	defaultRole?: string;
	/** URL to redirect after successful login */
	postLoginRedirect?: string;
	/** Prefer ID token claims over userinfo endpoint (OIDC) */
	preferIdToken?: boolean;
	/** Whether to fetch email from provider's dedicated email endpoint */
	fetchEmail?: boolean;
	/** Additional query parameters for authorization URL */
	additionalParams?: Record<string, string>;
	/** Custom function to fetch/transform user info */
	getUserInfo?: (accessToken: string, helpers: GetUserInfoHelpers) => Promise<any>;
	/** Custom function to validate token (for non-expiring tokens like GitHub) */
	validateToken?: (accessToken: string, logger?: Logger) => Promise<boolean>;
	/** Interval for periodic token validation (ms) - only for tokens without expiration */
	tokenValidationInterval?: number;
	/**
	 * Provider-specific configuration function (e.g., for tenant/domain setup).
	 * `extra` is preset-specific — currently only Okta's, for an optional
	 * custom authorization server identifier (HarperFast/oauth#264).
	 */
	configure?: (param: string, extra?: string) => Partial<OAuthProviderConfig>;
}

/**
 * Helpers passed to custom getUserInfo function
 */
export interface GetUserInfoHelpers {
	/** Default getUserInfo implementation to call */
	getUserInfo: (accessToken: string) => Promise<any>;
	logger?: Logger;
	/**
	 * Supplied on the plugin's own login callback path (#228) — every `getUserInfo` call
	 * `handleCallback` makes passes a resolver, whether or not an `onResolveEmail` hook is
	 * registered, so an adapter invoked that way can treat this as always present. It is
	 * `undefined` only for a direct `getUserInfo(accessToken)` call made without one (not done
	 * anywhere in this plugin today) — an adapter that might run outside the callback path
	 * should still check before calling it. Call with every email candidate the adapter
	 * fetched to get the resolved address, already validated to be one of the given
	 * candidates with
	 * `verified === true`. Composes an `onResolveEmail` hook (if registered and it expresses
	 * a preference) with the plugin's built-in existing-account default; `undefined` means
	 * either the hook declined (no preference) or the built-in default found no match — both
	 * mean the same thing to the caller: use the adapter's own fallback policy. Rejects (does
	 * not resolve to a fallback) with `ResolveEmailError` (invalid pick, a thrown hook, or a
	 * hook that doesn't settle within 5 seconds), `AmbiguousEmailError` (two or more verified
	 * addresses match different existing accounts, and the verified profile-or-primary
	 * address isn't one of them), or `EmailLookupError` (an account lookup failed mid-match);
	 * an adapter must let any of these propagate rather than catching them and using its own
	 * default.
	 */
	resolveEmail?: (candidates: readonly EmailCandidate[]) => Promise<string | undefined>;
}

/**
 * Normalized source of the email the plugin will trust:
 *  - `signed-oidc`          — a JWKS-signature-verified id token whose issuer was validated.
 *  - `github-authenticated` — GitHub's provider-authenticated `/user/emails` fetch.
 *  - `unauthenticated`      — anything else (unsigned/decoded-only token, plain UserInfo).
 * This is NORMALIZED: a decoded-but-unverified id token is reported `unauthenticated`, not
 * `signed-oidc`, so consumers cannot over-trust it.
 */
export type EmailProvenance = 'signed-oidc' | 'github-authenticated' | 'unauthenticated';

/**
 * Plugin-computed evidence about how the login's email/identity was established,
 * exposed to the `onLogin` hook (`oauthUser.authEvidence`) so a hook can decide whether
 * to trust the login before adopting an existing Harper account. The built-in gate is
 * unchanged and decides independently. Fields describe the values actually checked at
 * callback time; the object is a frozen login-time snapshot (not refreshed).
 */
export interface OAuthAuthEvidence {
	/** Normalized email source — see {@link EmailProvenance}. */
	readonly emailProvenance: EmailProvenance;
	/**
	 * The id token's JWKS signature was verified. Describes the ID TOKEN only — it says
	 * nothing about {@link email} or {@link emailVerified}, which may come from an unsigned
	 * UserInfo response (e.g. `fetchEmail: true` with an id token lacking an `email` claim,
	 * `preferIdToken: false`, or a custom `getUserInfo` adapter). Use {@link emailProvenance}
	 * or {@link emailAuthenticated} to gate on the email itself.
	 */
	readonly signatureVerified: boolean;
	/**
	 * An `iss` matched a configured issuer; the one that matched is {@link idTokenIssuer}.
	 * Like {@link signatureVerified}, this describes the ID TOKEN only, not the email.
	 */
	readonly issuerValidated: boolean;
	/**
	 * Provider `email_verified` for the standard email claim; `undefined` when unknown. This
	 * is the same unauthenticated provider claim as `OAuthUser.emailVerified` — it is not
	 * attested by {@link signatureVerified}/{@link issuerValidated} and can be `true` on an
	 * unsigned UserInfo body.
	 */
	readonly emailVerified: boolean | undefined;
	/**
	 * Attests {@link email}: `true` only when a usable verified email came from an
	 * authenticated source. It says nothing about `oauthUser.username`, which may be a
	 * reassignable handle — adopt the account you resolve from `email` (or from the
	 * `idTokenIssuer`+`idTokenSubject` pair), never from the username on this alone.
	 */
	readonly emailAuthenticated: boolean;
	/**
	 * The email this evidence describes — verified only when `emailAuthenticated` is `true`
	 * (it is populated regardless of trust). Use it, not a later-mutated `oauthUser.email`.
	 */
	readonly email: string | undefined;
	/** The validated id token issuer (`iss`) — pair with {@link idTokenSubject}; else `undefined`. */
	readonly idTokenIssuer: string | undefined;
	/** The verified id token subject (only when signature+issuer validated), else `undefined`. */
	readonly idTokenSubject: string | undefined;
}

/**
 * OAuth User Object
 * Represents a user authenticated via OAuth
 */
export interface OAuthUser {
	/** Username extracted from configured claim */
	username: string;
	role: string;
	/** OAuth provider name */
	provider: string;
	/** User ID from the OAuth provider */
	providerUserId?: string;
	email?: string;
	/**
	 * Whether the provider attests that `email` is verified. Normalized from
	 * the provider's boolean `email_verified` claim (OIDC providers; GitHub's
	 * /user/emails `verified` flag). `undefined` when the provider didn't say —
	 * gate on `emailVerified === true`, never on "not false".
	 */
	emailVerified?: boolean;
	/**
	 * Plugin-computed authenticated-source evidence, attached only when an `onLogin`
	 * hook is registered (non-enumerable, so it is not persisted into the session).
	 * See {@link OAuthAuthEvidence}. A hook that adopts an existing account should gate
	 * on `authEvidence.emailAuthenticated`, never on `emailVerified` alone; missing
	 * evidence means insufficient authentication. A custom policy over the individual
	 * `authEvidence` fields must still require `emailProvenance !== 'unauthenticated'` —
	 * `signatureVerified`/`issuerValidated` attest only the id token, not `email` or
	 * `emailVerified`, so a policy built from those alone can re-create the
	 * spoofable-email adoption bug this evidence exists to close.
	 */
	readonly authEvidence?: OAuthAuthEvidence;
	name?: string;
	/** Additional provider-specific data */
	metadata?: Record<string, any>;
}

/**
 * OAuth Token Response
 * Standard OAuth 2.0 token endpoint response
 */
export interface TokenResponse {
	access_token: string;
	/** Usually 'Bearer' */
	token_type?: string;
	/** Token lifetime in seconds */
	expires_in?: number;
	refresh_token?: string;
	/** ID token for OIDC providers */
	id_token?: string;
	/** Space-separated granted scopes */
	scope?: string;
	/** Error code if token request failed (some providers return 200 with error) */
	error?: string;
	/** Human-readable error description */
	error_description?: string;
	/** URL to documentation about the error */
	error_uri?: string;
}

/**
 * CSRF Token Data
 * Metadata stored with CSRF tokens during OAuth flow
 */
export interface CSRFTokenData {
	/** Unix timestamp when token was created */
	timestamp: number;
	/** URL to redirect to after successful authentication */
	originalUrl?: string;
	/** Session ID to link OAuth flow with existing session */
	sessionId?: string;
	/** SHA-256 (base64url) of the stable browser-binding secret; the callback requires the cookie to hash-match */
	browserNonceHash?: string;
	[key: string]: any;
}

/**
 * OAuth Provider Interface
 * Methods that OAuthProvider class implements
 */
export interface IOAuthProvider {
	config: OAuthProviderConfig;
	logger?: Logger;
	/** Generate CSRF token for OAuth state parameter */
	generateCSRFToken(metadata: Record<string, any>): Promise<string>;
	/** Verify and consume CSRF token (one-time use) */
	verifyCSRFToken(token: string): Promise<CSRFTokenData | null>;
	/** Build authorization URL with all required parameters */
	getAuthorizationUrl(state: string, redirectUri: string): string;
	/** Exchange authorization code for access/refresh tokens */
	exchangeCodeForToken(code: string, redirectUri: string): Promise<TokenResponse>;
	/** Fetch user information from provider. `idTokenSignatureVerified` gates whether
	 *  the resulting `_emailProvenance` may be `'signed-oidc'`. `onResolveEmail`, when given,
	 *  is threaded to a custom adapter's `GetUserInfoHelpers.resolveEmail` (#228). */
	getUserInfo(
		accessToken: string,
		idTokenClaims?: any,
		idTokenSignatureVerified?: boolean,
		onResolveEmail?: (candidates: readonly EmailCandidate[]) => Promise<string | null | undefined>
	): Promise<any>;
	/** Map provider user info to Harper user format */
	mapUserToHarper(userInfo: any): OAuthUser;
	/** Verify and decode ID token (OIDC only). Returns claims, whether the signature
	 *  was cryptographically verified via JWKS, and whether the issuer was validated
	 *  against the provider's expected issuer (config.issuer). */
	verifyIdToken?(idToken: string): Promise<{ claims: any; signatureVerified: boolean; issuerValidated: boolean }>;
	/** Exchange refresh token for new access token */
	refreshAccessToken?(refreshToken: string): Promise<TokenResponse>;
}

/**
 * Provider Registry Entry
 * Stores initialized provider instance with its config
 */
export interface ProviderRegistryEntry {
	/** Initialized OAuth provider instance */
	provider: IOAuthProvider;
	config: OAuthProviderConfig;
}

/**
 * Provider Registry
 * Collection of all configured OAuth providers keyed by name
 */
export interface ProviderRegistry {
	[providerName: string]: ProviderRegistryEntry;
}

// ============================================================================
// Additional Harper Types
// These types are not exported by the harper package but are needed by the plugin
// ============================================================================

/**
 * Harper Table Instance
 * Methods available on a Harper table
 */
export interface Table {
	/**
	 * Read a record. Without a context the read joins the caller's transaction
	 * (inside a REST request, the request's, which reads one snapshot). A
	 * context with no `transaction` opens a new transaction; Harper writes
	 * `context.transaction` onto it, so pass a new object for each read.
	 */
	get(id: string, context?: Record<string, unknown>): Promise<any>;
	/**
	 * Write a whole record (its primary key is read from the record). The
	 * optional context's `expiresAt` (epoch ms) sets the record's expiry; a
	 * context also opens its own transaction rather than joining the caller's.
	 */
	put(record: any, context?: { expiresAt?: number }): Promise<any>;
	/**
	 * Partial update: writes only the given fields, applied at commit on top of
	 * the record as then stored, so fields written by a concurrent request
	 * survive. A field value of `{ __op__: 'add', value: n }` adds `n` to the
	 * stored number (a missing field counts as 0). The optional context's
	 * `expiresAt` (epoch ms) sets the record's expiry.
	 */
	patch(id: string, update: Record<string, any>, context?: { expiresAt?: number }): Promise<void>;
	/** Delete a record. A context, as for `get`, opens a new transaction. */
	delete(id: string, context?: Record<string, unknown>): Promise<void>;
	/**
	 * Enumerate records matching a query. An empty query (`{}`) returns all rows.
	 * The runtime table returns an `AsyncIterable`; consume with `for await`.
	 */
	search(query: Record<string, any>): AsyncIterable<any>;
}

/**
 * Logger Interface
 * Harper's logger interface for component logging
 */
export interface Logger {
	info?: (message: string, ...args: any[]) => void;
	error?: (message: string, ...args: any[]) => void;
	warn?: (message: string, ...args: any[]) => void;
	debug?: (message: string, ...args: any[]) => void;
}

/**
 * Harper HTTP Request
 * Extended Node.js IncomingMessage with Harper additions
 */
export interface Request extends IncomingMessage {
	/** Authenticated Harper user or username string */
	user?: User | string;
	session?: Session;
	headers: IncomingMessage['headers'];
	/** Client IP address */
	ip?: string;
	/**
	 * Request path (no query string). Harper populates this on the runtime
	 * request; it's declared here so middleware can read `request.pathname`
	 * without an `(request as any)` cast. (`url` — path + query — is inherited
	 * from `IncomingMessage`.)
	 */
	pathname?: string;
	/**
	 * Verified MCP access-token claims, populated by `withMCPAuth` after a
	 * successful Bearer validation. Absent when the request was not guarded by
	 * `withMCPAuth` or did not pass validation (those requests are rejected
	 * before the wrapped handler runs).
	 */
	mcp?: MCPRequestClaims;
}

/**
 * Verified MCP access-token claims attached to the request by `withMCPAuth`.
 * The app's MCP handler reads these to authorize per user/client.
 */
export interface MCPRequestClaims {
	/** Token subject — the end-user identifier (`sub`). */
	sub: string;
	/** OAuth client that obtained the token (CIMD URL, DCR id, or static client id). */
	client_id: string;
	/** Audience (`aud`): the protected resource the token was minted for. */
	aud: string;
	/** Space-separated granted scopes (`scope`), if any. */
	scope?: string;
}

/**
 * OAuth Session Metadata
 * How the session's identity was established. Stamped at login and preserved
 * across token refresh so a session's provenance is durable:
 *  - `verified`          — adopted/created from a verified email carried by an
 *                          authenticated source (JWKS-signed OIDC token with a
 *                          validated issuer, or GitHub's authenticated email).
 *  - `hook`              — identity supplied by the application's onLogin hook.
 *  - `operator-override` — an unverified claim adopted an existing account
 *                          because `allowUnverifiedClaimInheritance` is enabled.
 *  - `untrusted`         — no authenticated claim and no account; the session
 *                          carries a non-resolvable quarantine principal.
 *
 * A session that predates provenance stamping carries no `authTrust` at all.
 */
export type AuthTrust = 'verified' | 'hook' | 'operator-override' | 'untrusted';

/**
 * Token and expiration data stored in session for automatic refresh
 */
export interface OAuthSessionMetadata {
	/**
	 * Provider configuration ID/key from config (e.g., 'my-custom-github', 'production-okta').
	 * @deprecated Use `providerConfigId` instead. This field is maintained for backwards compatibility only.
	 */
	provider: string;
	/** Provider configuration ID/key from config (e.g., 'my-custom-github', 'production-okta'). */
	providerConfigId: string;
	/** OAuth provider type (e.g., 'github', 'google', 'okta') */
	providerType: string;
	/** Current access token */
	accessToken: string;
	/** Refresh token for obtaining new access tokens */
	refreshToken?: string;
	/** Unix timestamp (ms) when the access token expires */
	expiresAt?: number;
	/** Unix timestamp (ms) when to proactively refresh (80% of lifetime) */
	refreshThreshold?: number;
	/** Space-separated list of granted scopes */
	scope?: string;
	/** Token type (usually 'Bearer') */
	tokenType?: string;
	/** Unix timestamp (ms) of last successful token refresh */
	lastRefreshed?: number;
	/** Unix timestamp (ms) of last token validation (for non-expiring tokens) */
	lastValidated?: number;
	/** How this session's identity was established (see {@link AuthTrust}). */
	authTrust?: AuthTrust;
}

/**
 * Harper Session
 * Session data stored for authenticated users
 */
export interface Session {
	id?: string;
	/** Harper username (string) */
	user?: string;
	/** Full OAuth user object */
	oauthUser?: OAuthUser;
	/** OAuth session metadata for automatic token refresh */
	oauth?: OAuthSessionMetadata;
	/** Async session update method (when available) */
	update?: (data: Partial<Session>) => Promise<void>;
}

// Re-export Harper types for convenience
export type { Scope, User, RequestTarget };
