import type { Logger, MCPClientRecord, MCPConfig, MCPStaticClientConfig } from '../../types.ts';
import { isUnresolvedEnvPlaceholder, isUnsetConfigValue } from '../envPlaceholder.ts';
import { isCimdClientId, MAX_CLIENT_ID_LENGTH } from './cimd.ts';
import { validateRedirectUri } from './clientValidator.ts';

const STATIC_CLIENT_ID_PATTERN = /^[\x21-\x7e]+$/;
/** The shape of a DCR-minted client_id (randomUUID); reserved so a static client never shadows a registered one. */
const DCR_CLIENT_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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
 * on a loopback host) without a fragment. Throws naming the offending key, except that a redirect URI
 * that is blank or an unset `${VAR}` is dropped with a warning, and a client left with none is skipped:
 * it is not configured, so no authorization request can name it.
 */
export function normalizeStaticClients(mcpConfig: MCPConfig, logger?: Logger): void {
	const raw: unknown = mcpConfig.staticClients;
	if (raw === undefined || raw === null) {
		delete mcpConfig.staticClients;
		return;
	}
	if (!Array.isArray(raw)) {
		throw new Error('mcp.staticClients must be a list of { clientId, redirectUris } entries');
	}
	const seen = new Set<string>();
	const normalized: MCPStaticClientConfig[] = [];
	raw.forEach((entry: unknown, index: number) => {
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
		const unset = uris.filter(isUnsetConfigValue);
		const setUris = uris.filter((uri) => !isUnsetConfigValue(uri));
		for (const uri of setUris) {
			const problem = validateRedirectUri(uri, undefined);
			if (problem) throw new Error(`${key}.redirectUris: ${problem}`);
		}

		if (clientName !== undefined && clientName !== null && (typeof clientName !== 'string' || !clientName.trim())) {
			throw new Error(`${key}.clientName must be a non-empty string when set`);
		}
		if (unset.length > 0) {
			logger?.warn?.(
				setUris.length === 0
					? `OAuth: ${key}.redirectUris has none set (got ${JSON.stringify(unset)}); skipping static client ` +
							`${JSON.stringify(clientId)}, so it cannot obtain tokens`
					: `OAuth: ${key}.redirectUris: ignoring ${JSON.stringify(unset)}, which is not set`
			);
			if (setUris.length === 0) return;
		}
		normalized.push({
			clientId,
			redirectUris: setUris as string[],
			...(typeof clientName === 'string' ? { clientName: clientName.trim() } : {}),
		});
	});
	mcpConfig.staticClients = normalized;
}
