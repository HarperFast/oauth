/**
 * Clients registered in configuration (`mcp.staticClients`): first-party public clients, such as a
 * native app, that need a stable `client_id` an operator can name in `mcp.additionalResources`.
 * They resolve ahead of CIMD and DCR and behave as stored public clients: PKCE, no secret,
 * `authorization_code` and `refresh_token`.
 */

import type { MCPClientRecord, MCPConfig } from '../../types.ts';
import { isUnresolvedEnvPlaceholder } from '../envPlaceholder.ts';
import { isCimdClientId, MAX_CLIENT_ID_LENGTH } from './cimd.ts';
import { validateRedirectUri } from './clientValidator.ts';

const STATIC_CLIENT_ID_PATTERN = /^[\x21-\x7e]+$/;
/** The shape of a DCR-minted client_id (randomUUID); reserved so a static client never shadows a registered one. */
const DCR_CLIENT_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The configured client with this id as a fresh client record, or undefined. */
export function findStaticClient(clientId: string, mcpConfig: MCPConfig | undefined): MCPClientRecord | undefined {
	const list = mcpConfig?.staticClients;
	if (!Array.isArray(list)) return undefined;
	const entry = list.find((candidate) => candidate?.clientId === clientId);
	if (!entry || !Array.isArray(entry.redirectUris)) return undefined;
	return {
		client_id: entry.clientId,
		...(typeof entry.clientName === 'string' ? { client_name: entry.clientName } : {}),
		redirect_uris: [...entry.redirectUris],
		grant_types: ['authorization_code', 'refresh_token'],
		response_types: ['code'],
		token_endpoint_auth_method: 'none',
		client_id_issued_at: 0,
	};
}

/**
 * Normalize `mcp.staticClients` in place (only called while MCP is enabled). Absent or null means
 * none. Each entry needs a unique `clientId` of visible ASCII that is neither a URL a CIMD lookup
 * would claim nor a UUID a DCR registration could mint, and `redirectUris` that are https (or http
 * on a loopback host) without a fragment. Throws naming the offending key.
 */
export function normalizeStaticClients(mcpConfig: MCPConfig): void {
	const raw: unknown = mcpConfig.staticClients;
	if (raw === undefined || raw === null) {
		delete mcpConfig.staticClients;
		return;
	}
	if (!Array.isArray(raw)) {
		throw new Error('mcp.staticClients must be a list of { clientId, redirectUris } entries');
	}
	const seen = new Set<string>();
	mcpConfig.staticClients = raw.map((entry: unknown, index: number) => {
		const key = `mcp.staticClients[${index}]`;
		if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
			throw new Error(`${key} must be a mapping with clientId and redirectUris`);
		}
		const { clientId, redirectUris, clientName } = entry as Record<string, unknown>;
		if (
			typeof clientId !== 'string' ||
			isUnresolvedEnvPlaceholder(clientId) ||
			clientId.length > MAX_CLIENT_ID_LENGTH ||
			!STATIC_CLIENT_ID_PATTERN.test(clientId)
		) {
			throw new Error(`${key}.clientId must be a non-empty string of visible ASCII characters`);
		}
		if (isCimdClientId(clientId)) {
			throw new Error(`${key}.clientId must not be an https URL; those identify Client ID Metadata Documents`);
		}
		if (DCR_CLIENT_ID_PATTERN.test(clientId)) {
			throw new Error(`${key}.clientId must not be a UUID; those identify dynamically registered clients`);
		}
		if (seen.has(clientId)) {
			throw new Error(`${key}.clientId ${JSON.stringify(clientId)} is configured more than once`);
		}
		seen.add(clientId);

		const uris: unknown[] = Array.isArray(redirectUris)
			? redirectUris
			: redirectUris === undefined
				? []
				: [redirectUris];
		if (uris.length === 0) {
			throw new Error(`${key}.redirectUris must list at least one redirect URI`);
		}
		for (const uri of uris) {
			const problem = isUnresolvedEnvPlaceholder(uri)
				? `redirect_uri is an unresolved env placeholder: ${String(uri)}`
				: validateRedirectUri(uri, undefined);
			if (problem) throw new Error(`${key}.redirectUris: ${problem}`);
		}

		if (clientName !== undefined && clientName !== null && (typeof clientName !== 'string' || !clientName.trim())) {
			throw new Error(`${key}.clientName must be a non-empty string when set`);
		}
		return {
			clientId,
			redirectUris: uris as string[],
			...(typeof clientName === 'string' ? { clientName: clientName.trim() } : {}),
		};
	});
}
