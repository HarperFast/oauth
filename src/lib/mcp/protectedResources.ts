import type { Logger, MCPAdditionalResourceConfig, MCPConfig } from '../../types.ts';
import { isUnresolvedEnvPlaceholder, isUnsetConfigValue } from '../envPlaceholder.ts';
import { hasAmbiguousPathSegments } from './withMCPAuth.ts';
import { resolveResource } from './wellKnown.ts';

interface HarperRequest {
	host?: string;
	protocol?: string;
	headers?: Record<string, any>;
}

export interface ProtectedResource {
	resource: string;
	isDefault: boolean;
	/** Read at each check, so an allowlist edited in place applies at once. */
	entry: { clientIds?: unknown } | undefined;
}

/**
 * The configured resource with exactly this URI, or undefined. Additional resources are matched
 * first, so an entry that (against normalization) repeats the default keeps its allowlist.
 */
export function findProtectedResource(
	resource: unknown,
	request: HarperRequest | undefined,
	mcpConfig: MCPConfig,
	table: ResourceTable = resourcePathTable(mcpConfig)
): ProtectedResource | undefined {
	if (typeof resource !== 'string') return undefined;
	const target = table.byResource.get(resource);
	if (target) return target;
	// Without mcp.issuer or mcp.resource the default resource depends on the request host.
	return resource === resolveResource(request ?? {}, mcpConfig)
		? { resource, isDefault: true, entry: undefined }
		: undefined;
}

export function resourceAdmitsClient(target: ProtectedResource, clientId: unknown): boolean {
	if (target.isDefault) return true;
	const clientIds = target.entry?.clientIds;
	return typeof clientId === 'string' && Array.isArray(clientIds) && clientIds.includes(clientId);
}

/** A grant with no recorded resource predates resource binding; the signing path refuses it. */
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

export interface ResourcePath {
	target: ProtectedResource;
	/** Null when the URI does not parse: it then owns every path, so its tokens are refused. */
	pathname: string | null;
	prefix: string | undefined;
}

export interface ResourceTable {
	entries: readonly ResourcePath[];
	byResource: ReadonlyMap<string, ProtectedResource>;
	pathOwners: readonly ResourcePath[];
	byFirstSegment: ReadonlyMap<string, readonly ResourcePath[]>;
	ownsEveryPath: ResourcePath | undefined;
	/** The list may be edited in place, so a holder of this table must ask `resourcePathTable` again. */
	editable: boolean;
}

interface CachedResourceTable {
	resource: unknown;
	issuer: unknown;
	additional: unknown;
	/** Each entry and its resource, flattened, for a list that may be edited in place. */
	editable: unknown[] | undefined;
	table: ResourceTable;
}

const resourceTables = new WeakMap<MCPConfig, CachedResourceTable>();

function unchangedInPlace(editable: unknown[], list: unknown): boolean {
	if (!Array.isArray(list) || list.length * 2 !== editable.length) return false;
	for (let i = 0; i < list.length; i++) {
		if (list[i] !== editable[2 * i] || list[i]?.resource !== editable[2 * i + 1]) return false;
	}
	return true;
}

/**
 * Every configured resource with the path it owns, additional resources first. Cached per config
 * object and rebuilt when `mcp.resource`, `mcp.issuer` or the `mcp.additionalResources` list is
 * replaced. A list frozen with its entries, as normalization leaves it, is compared by identity; any
 * other list, such as one a `getConfig` hands `withMCPAuth`, entry by entry, so an in-place edit applies.
 * The default resource is resolved without a request, so with neither `mcp.issuer` nor `mcp.resource`
 * its URI is a placeholder origin: it is left out of `byResource`, and only its path counts.
 */
export function resourcePathTable(mcpConfig: MCPConfig): ResourceTable {
	const cached = resourceTables.get(mcpConfig);
	if (
		cached &&
		cached.resource === mcpConfig.resource &&
		cached.issuer === mcpConfig.issuer &&
		cached.additional === mcpConfig.additionalResources &&
		(cached.editable === undefined || unchangedInPlace(cached.editable, cached.additional))
	) {
		return cached.table;
	}
	const targets: ProtectedResource[] = [];
	const list: unknown = mcpConfig.additionalResources;
	if (Array.isArray(list)) {
		for (const entry of list) {
			if (typeof entry?.resource === 'string') targets.push({ resource: entry.resource, isDefault: false, entry });
		}
	}
	const defaultTarget: ProtectedResource = {
		resource: resolveResource({}, mcpConfig),
		isDefault: true,
		entry: undefined,
	};
	targets.push(defaultTarget);
	const defaultIsPinned = Boolean(mcpConfig.resource || mcpConfig.issuer);

	const entries: ResourcePath[] = [];
	const byResource = new Map<string, ProtectedResource>();
	const pathOwners: ResourcePath[] = [];
	const byFirstSegment = new Map<string, ResourcePath[]>();
	let ownsEveryPath: ResourcePath | undefined;
	for (const target of targets) {
		const pathname = resourcePathname(target.resource);
		const entry: ResourcePath = {
			target,
			pathname,
			prefix: pathname && pathname !== '/' ? `${pathname}/` : undefined,
		};
		entries.push(entry);
		if (!byResource.has(target.resource) && (target !== defaultTarget || defaultIsPinned)) {
			byResource.set(target.resource, target);
		}
		if (pathname === null) {
			ownsEveryPath ??= entry;
		} else if (entry.prefix !== undefined) {
			pathOwners.push(entry);
			const segment = firstSegment(pathname);
			const bucket = byFirstSegment.get(segment);
			if (bucket) bucket.push(entry);
			else byFirstSegment.set(segment, [entry]);
		}
	}
	const frozen = !Array.isArray(list) || (Object.isFrozen(list) && list.every((entry) => Object.isFrozen(entry)));
	const table: ResourceTable = { entries, byResource, pathOwners, byFirstSegment, ownsEveryPath, editable: !frozen };
	resourceTables.set(mcpConfig, {
		resource: mcpConfig.resource,
		issuer: mcpConfig.issuer,
		additional: list,
		editable: frozen ? undefined : (list as unknown[]).flatMap((entry: any) => [entry, entry?.resource]),
		table,
	});
	return table;
}

/** Below this many path owners a scan is cheaper than cutting out and hashing the first segment. */
const SCAN_LIMIT = 8;

function firstSegment(path: string): string {
	const end = path.indexOf('/', 1);
	return end === -1 ? path : path.slice(0, end);
}

/** An origin-root resource owns no path, so no token is a credential for every route. */
export function resourceOwningPath(table: ResourceTable, path: string): ResourcePath | undefined {
	if (table.ownsEveryPath) return table.ownsEveryPath;
	const candidates =
		table.pathOwners.length <= SCAN_LIMIT ? table.pathOwners : table.byFirstSegment.get(firstSegment(path));
	if (!candidates) return undefined;
	for (const entry of candidates) {
		if (path === entry.pathname || path.startsWith(entry.prefix!)) return entry;
	}
	return undefined;
}

function resourcePathname(resource: string): string | null {
	try {
		const { pathname } = new URL(resource);
		const normalized = pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
		return normalized || '/';
	} catch {
		return null;
	}
}

function pathWithin(path: string, owner: string): boolean {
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
 * request path), and a non-empty `clientIds` list. Throws naming the offending key, except that an
 * entry whose `resource` is blank or an unset `${VAR}` is skipped with a warning: it is not
 * configured, claims no path, and no token can name it. The list and its entries are frozen, because
 * lookups are cached per list; a `clientIds` list is read at each check and may be edited in place.
 */
export function normalizeAdditionalResources(mcpConfig: MCPConfig, logger?: Logger): void {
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

	const normalized: MCPAdditionalResourceConfig[] = [];
	raw.forEach((entry: unknown, index: number) => {
		const key = `mcp.additionalResources[${index}]`;
		if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
			throw new Error(`${key} must be a mapping with resource and clientIds`);
		}
		const { resource, clientIds } = entry as { resource?: unknown; clientIds?: unknown };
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
		if (isUnsetConfigValue(resource)) {
			logger?.warn?.(
				`OAuth: ${key}.resource is not set (got ${JSON.stringify(resource)}); skipping that entry, so no ` +
					'tokens are issued for it'
			);
			return;
		}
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
		normalized.push(Object.freeze({ resource: url.href, clientIds: normalizedIds }));
	});
	mcpConfig.additionalResources = Object.freeze(normalized);
}
