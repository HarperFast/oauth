/**
 * The protected resources this authorization server issues tokens for: the default resource
 * (`mcp.resource`, open to every client) and `mcp.additionalResources`, each on its own path and
 * limited to the clients it lists. See docs/mcp-oauth.md "Additional protected resources".
 */

import type { MCPConfig } from '../../types.ts';
import { isUnresolvedEnvPlaceholder } from '../envPlaceholder.ts';
import { hasAmbiguousPathSegments } from './withMCPAuth.ts';
import { resolveResource } from './wellKnown.ts';

interface HarperRequest {
	host?: string;
	protocol?: string;
	headers?: Record<string, any>;
}

export interface ProtectedResource {
	resource: string;
	/** The default resource admits every client; an additional resource only `clientIds`. */
	isDefault: boolean;
	clientIds: readonly string[];
}

const NO_CLIENTS: readonly string[] = Object.freeze([]);

/**
 * The additional resources, in configured order. Read defensively: a malformed entry (only possible
 * when config bypassed normalization, e.g. an injected `getConfig`) admits no client.
 */
export function additionalResources(mcpConfig: MCPConfig | undefined): ProtectedResource[] {
	const list = mcpConfig?.additionalResources;
	if (!Array.isArray(list)) return [];
	const result: ProtectedResource[] = [];
	for (const entry of list) {
		if (entry && typeof entry.resource === 'string') result.push(toProtectedResource(entry.resource, entry.clientIds));
	}
	return result;
}

function toProtectedResource(resource: string, clientIds: unknown): ProtectedResource {
	return {
		resource,
		isDefault: false,
		clientIds: Array.isArray(clientIds) ? clientIds.filter((id): id is string => typeof id === 'string') : NO_CLIENTS,
	};
}

/**
 * The configured resource with exactly this URI, or undefined. Additional resources are matched
 * first, so an entry that (against normalization) repeats the default keeps its allowlist.
 */
export function findProtectedResource(
	resource: unknown,
	request: HarperRequest | undefined,
	mcpConfig: MCPConfig
): ProtectedResource | undefined {
	if (typeof resource !== 'string') return undefined;
	const list = mcpConfig.additionalResources;
	if (Array.isArray(list)) {
		for (const entry of list) {
			if (entry?.resource === resource) return toProtectedResource(resource, entry.clientIds);
		}
	}
	return resource === resolveResource(request ?? {}, mcpConfig)
		? { resource, isDefault: true, clientIds: NO_CLIENTS }
		: undefined;
}

export function resourceAdmitsClient(target: ProtectedResource, clientId: string): boolean {
	return target.isDefault || target.clientIds.includes(clientId);
}

/**
 * Whether a code or refresh family bound to `resource` may still be redeemed by `clientId`: only
 * while that resource is configured and admits the client, so removing a resource or delisting a
 * client ends its grants. A grant with no recorded resource predates resource binding and is left
 * to the signing path, which refuses it.
 */
export function grantResourceAdmitsClient(
	resource: unknown,
	clientId: string,
	request: HarperRequest | undefined,
	mcpConfig: MCPConfig
): boolean {
	if (typeof resource !== 'string') return true;
	const target = findProtectedResource(resource, request, mcpConfig);
	return target !== undefined && resourceAdmitsClient(target, clientId);
}

/** A configured resource with the request paths it owns. */
export interface ResourcePath {
	target: ProtectedResource;
	/** Null when the URI does not parse: it then owns every path, so its tokens are refused. */
	pathname: string | null;
	prefix: string | undefined;
}

interface ResourcePathTableEntry {
	resource: unknown;
	issuer: unknown;
	additional: unknown;
	table: readonly ResourcePath[];
}

const resourcePathTables = new WeakMap<MCPConfig, ResourcePathTableEntry>();

/**
 * Every configured resource with the path it owns, additional resources first (as in
 * {@link findProtectedResource}). Built once per config object and rebuilt when its resource inputs
 * change. The default resource is resolved without a request, so with no `mcp.issuer` its URI is a
 * placeholder origin; only its path and `isDefault` are meaningful then.
 */
export function resourcePathTable(mcpConfig: MCPConfig): readonly ResourcePath[] {
	const cached = resourcePathTables.get(mcpConfig);
	if (
		cached &&
		cached.resource === mcpConfig.resource &&
		cached.issuer === mcpConfig.issuer &&
		cached.additional === mcpConfig.additionalResources
	) {
		return cached.table;
	}
	const table = [
		...additionalResources(mcpConfig),
		{ resource: resolveResource({}, mcpConfig), isDefault: true, clientIds: NO_CLIENTS },
	].map((target): ResourcePath => {
		const pathname = resourcePathname(target.resource);
		return { target, pathname, prefix: pathname && pathname !== '/' ? `${pathname}/` : undefined };
	});
	resourcePathTables.set(mcpConfig, {
		resource: mcpConfig.resource,
		issuer: mcpConfig.issuer,
		additional: mcpConfig.additionalResources,
		table,
	});
	return table;
}

/**
 * The resource whose path owns request path `path`, if any. An origin-root resource owns nothing, so
 * a token is never a credential for every route.
 */
export function resourceOwningPath(table: readonly ResourcePath[], path: string): ResourcePath | undefined {
	for (const entry of table) {
		if (entry.pathname === null) return entry;
		if (entry.prefix !== undefined && (path === entry.pathname || path.startsWith(entry.prefix))) return entry;
	}
	return undefined;
}

/** A resource URI's path without one trailing slash (`/` for the origin root), or null if unparseable. */
export function resourcePathname(resource: string): string | null {
	try {
		const { pathname } = new URL(resource);
		const normalized = pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
		return normalized || '/';
	} catch {
		return null;
	}
}

/** `path` is `owner` or a segment-bounded sub-path of it (`/app` owns `/app/x`, not `/apps`). */
export function pathWithin(path: string, owner: string): boolean {
	return (
		path === owner || (path.length > owner.length && path.charCodeAt(owner.length) === 47 && path.startsWith(owner))
	);
}

function describe(value: unknown): string {
	return typeof value === 'string' ? JSON.stringify(value.replace(/(\/\/)[^/@]+@/g, '$1<redacted>@')) : typeof value;
}

/**
 * Normalize `mcp.additionalResources` in place (only called while MCP is enabled, after
 * `mcp.resource` is validated). Absent or null means none. Each entry needs a canonical
 * absolute http(s) `resource` with a non-root path that does not overlap the default resource's
 * path or another entry's (compared by path alone, since the core Bearer validator only sees the
 * request path), and a non-empty `clientIds` list. Throws naming the offending key.
 */
export function normalizeAdditionalResources(mcpConfig: MCPConfig): void {
	const raw: unknown = mcpConfig.additionalResources;
	if (raw === undefined || raw === null) {
		delete mcpConfig.additionalResources;
		return;
	}
	if (!Array.isArray(raw)) {
		throw new Error('mcp.additionalResources must be a list of { resource, clientIds } entries');
	}
	const defaultPath = resourcePathname(resolveResource({}, mcpConfig));
	const claimed: Array<{ path: string; key: string }> = [];
	if (defaultPath && defaultPath !== '/') claimed.push({ path: defaultPath, key: 'mcp.resource' });

	mcpConfig.additionalResources = raw.map((entry: unknown, index: number) => {
		const key = `mcp.additionalResources[${index}]`;
		if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
			throw new Error(`${key} must be a mapping with resource and clientIds`);
		}
		const { resource, clientIds } = entry as { resource?: unknown; clientIds?: unknown };
		let url: URL | undefined;
		if (typeof resource === 'string') {
			try {
				url = new URL(resource);
			} catch {
				url = undefined;
			}
		}
		if (
			!url ||
			(url.protocol !== 'https:' && url.protocol !== 'http:') ||
			url.search !== '' ||
			url.hash !== '' ||
			url.username !== '' ||
			url.password !== ''
		) {
			throw new Error(
				`${key}.resource must be an absolute http(s) URL without query, fragment, or credentials (got: ${describe(resource)})`
			);
		}
		const path = resourcePathname(url.href)!;
		if (path === '/') {
			throw new Error(
				`${key}.resource must have its own path (e.g. https://host/app), never the origin root, so its ` +
					'tokens are not a credential for every route'
			);
		}
		if (hasAmbiguousPathSegments(url.pathname)) {
			throw new Error(`${key}.resource path must not contain empty, dot, or encoded-separator segments`);
		}
		if (url.href !== resource) {
			throw new Error(`${key}.resource must be written in canonical form: ${JSON.stringify(url.href)}`);
		}
		const overlap = claimed.find((other) => pathWithin(path, other.path) || pathWithin(other.path, path));
		if (overlap) {
			throw new Error(`${key}.resource path ${path} overlaps ${overlap.key}'s path ${overlap.path}`);
		}
		claimed.push({ path, key: `${key}.resource` });

		const ids: unknown[] = Array.isArray(clientIds) ? clientIds : clientIds === undefined ? [] : [clientIds];
		const normalizedIds = ids.map((id) => {
			if (typeof id !== 'string' || !id.trim() || isUnresolvedEnvPlaceholder(id)) {
				throw new Error(`${key}.clientIds entries must be client_id strings (got: ${describe(id)})`);
			}
			return id.trim();
		});
		if (normalizedIds.length === 0) {
			throw new Error(`${key}.clientIds must list at least one client_id allowed to obtain tokens for it`);
		}
		return { resource: url.href, clientIds: normalizedIds };
	});
}
