/**
 * MCP Callback Branch
 *
 * Invoked from the main `handleCallback` (handlers.ts) when the verified
 * CSRF state carries an `mcp` payload — i.e., the flow was kicked off by
 * /oauth/mcp/authorize, not /oauth/<provider>/login. We've already
 * completed the upstream OAuth dance and run the `onLogin` hook; this
 * function mints the MCP authorization code and redirects the user-agent
 * back to the MCP client's `redirect_uri`.
 *
 * Importantly: this branch does NOT create a Harper session. MCP and
 * human-session lifecycles are kept independent in v1 (matches the
 * "independent lifecycle" resolved decision in #86). Future stages may
 * add an opt-in for joint sessions.
 *
 * Never include the upstream IdP token in the response to the MCP client
 * — that's the spec-mandated "no token passthrough" rule.
 */

import { randomBytes } from 'node:crypto';
import type { Logger, MCPAuthCodeRecord, MCPAuthorizeState, MCPConfig, Request } from '../../types.ts';
import { MCPAuthCodeStore } from './authCodeStore.ts';
import { isClientAuthMethod } from './clientAuthMethod.ts';
import { redactQuarantinePrincipal } from '../quarantinePrincipal.ts';
import { resolveIssuer } from './wellKnown.ts';
import { grantResourceAdmitsClient } from './protectedResources.ts';

type Redirect = {
	status: 302;
	headers: { Location: string };
};

function buildSuccessRedirect(
	redirectUri: string,
	code: string,
	clientState: string | undefined,
	issuer: string
): Redirect {
	const url = new URL(redirectUri);
	url.searchParams.set('code', code);
	if (clientState) url.searchParams.set('state', clientState);
	url.searchParams.set('iss', issuer);
	return { status: 302, headers: { Location: url.toString() } };
}

function buildErrorRedirect(
	redirectUri: string,
	error: string,
	description: string,
	clientState: string | undefined,
	issuer: string
): Redirect {
	const url = new URL(redirectUri);
	url.searchParams.set('error', error);
	url.searchParams.set('error_description', description);
	if (clientState) url.searchParams.set('state', clientState);
	url.searchParams.set('iss', issuer);
	return { status: 302, headers: { Location: url.toString() } };
}

/**
 * Mint an MCP authorization code and redirect to the MCP client.
 *
 * `userIdentifier` is the resolved Harper identity — the caller passes
 * `hookData?.user ?? oauthUser.username`, so any onLogin mapping that the
 * human-session branch would apply is also reflected on the auth code
 * (and downstream JWT in Stage 4).
 *
 * `mcpConfig` is used to resolve the issuer (RFC 9207 `iss` on the redirect). `getConfig` returns the
 * live config, against which the resource allowlist is checked just before the code is minted.
 */
export async function handleMCPCallback(
	request: Request,
	mcpState: MCPAuthorizeState,
	userIdentifier: string,
	mcpConfig: MCPConfig,
	logger?: Logger,
	getConfig: () => MCPConfig | undefined = () => mcpConfig
): Promise<Redirect> {
	const issuer = resolveIssuer(request as any, mcpConfig);
	// Defense in depth: the caller rejects unbound (pre-activation) states
	// before the upstream exchange; never mint an unbound code.
	if (!isClientAuthMethod(mcpState.clientAuthMethod)) {
		return buildErrorRedirect(
			mcpState.redirectUri,
			'invalid_request',
			'Authorization request predates client authentication binding; start authorization again',
			mcpState.clientState,
			issuer
		);
	}
	const live = getConfig();
	if (!live?.enabled || !grantResourceAdmitsClient(mcpState.resource, mcpState.clientId, request as any, live)) {
		return buildErrorRedirect(
			mcpState.redirectUri,
			'invalid_target',
			'resource is not available to this client',
			mcpState.clientState,
			issuer
		);
	}
	const code = randomBytes(32).toString('base64url');
	const record: MCPAuthCodeRecord = {
		code,
		client_id: mcpState.clientId,
		user: userIdentifier,
		resource: mcpState.resource,
		code_challenge: mcpState.codeChallenge,
		code_challenge_method: mcpState.codeChallengeMethod,
		redirect_uri: mcpState.redirectUri,
		scope: mcpState.scope,
		client_auth_method: mcpState.clientAuthMethod,
	};

	const store = new MCPAuthCodeStore(logger);
	try {
		await store.set(record);
	} catch (error) {
		logger?.error?.(
			'MCP callback: failed to persist auth code:',
			error instanceof Error ? error.message : String(error)
		);
		return buildErrorRedirect(
			mcpState.redirectUri,
			'server_error',
			'Failed to persist authorization code',
			mcpState.clientState,
			issuer
		);
	}

	// Redact the quarantine principal's random suffix here — it's the log line, not
	// the audit trail. `oauth.mcp.token.issued` (token.ts) deliberately keeps the
	// full sub: an audit event's purpose is to record the exact identity a token
	// was issued for.
	logger?.info?.(
		`MCP callback: minted auth code for client=${mcpState.clientId} user=${JSON.stringify(redactQuarantinePrincipal(userIdentifier))}`
	);
	return buildSuccessRedirect(mcpState.redirectUri, code, mcpState.clientState, issuer);
}
