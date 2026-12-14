// Run: npm run build && node --import ./test/helpers/harper-mock.mjs benchmarks/protected-resources.mjs
// Nanoseconds per call, median of 7 runs, for the paths additional resources touch. Configs are normalized as
// the plugin normalizes them, except the column that injects a list into withMCPAuth as-is. Set
// BENCH_ROOT=<checkout> to time another build; one without additional resources prints the first table only.
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';

const root = process.env.BENCH_ROOT ?? process.cwd();
const load = (path) => import(pathToFileURL(join(root, path)).href);
const { createMCPBearerValidator } = await load('dist/lib/mcp/bearerValidator.js');
const { withMCPAuth } = await load('dist/lib/mcp/withMCPAuth.js');
const { signAccessToken } = await load('dist/lib/mcp/tokenIssuer.js');
const { SIGNING_KEY_ID } = await load('dist/lib/mcp/keyStore.js');
const { normalizeAdditionalResources } = await load('dist/lib/mcp/protectedResources.js').catch(() => ({}));

const { publicKey, privateKey } = generateKeyPairSync('rsa', {
	modulusLength: 2048,
	publicKeyEncoding: { type: 'spki', format: 'pem' },
	privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
const key = {
	kid: SIGNING_KEY_ID,
	alg: 'RS256',
	public_key_pem: publicKey,
	private_key_pem: privateKey,
	created_at: 1,
};
const keys = [key];
const keyStore = {
	async getAllPublicKeys() {
		return keys;
	},
};
const silent = { error() {}, warn() {}, info() {}, debug() {} };
const ISSUER = 'https://as.example.com';
const RESOURCE = `${ISSUER}/mcp`;
const mint = (audience, clientId = 'native-app') =>
	signAccessToken({ issuer: ISSUER, subject: 'alice', audience, clientId, scope: 'mcp', ttlSeconds: 3600 }, key).token;
const operationToken = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ username: 'admin' })).toString('base64url')}.sig`;

function config(paths, clientIds = ['native-app', 'other-app'], normalize = true) {
	const additionalResources = paths.map((path) => ({ resource: `${ISSUER}${path}`, clientIds: [...clientIds] }));
	const cfg = { enabled: true, issuer: ISSUER, resource: RESOURCE };
	if (additionalResources.length > 0) cfg.additionalResources = additionalResources;
	if (normalize) normalizeAdditionalResources?.(cfg);
	return cfg;
}

async function median(fn, iterations) {
	for (let i = 0; i < iterations / 5; i++) await fn();
	const runs = [];
	for (let run = 0; run < 7; run++) {
		const start = process.hrtime.bigint();
		for (let i = 0; i < iterations; i++) await fn();
		runs.push(Number(process.hrtime.bigint() - start) / iterations);
	}
	return Math.round(runs.sort((a, b) => a - b)[3]);
}

function medianSync(fn, iterations) {
	for (let i = 0; i < iterations / 5; i++) fn();
	const runs = [];
	for (let run = 0; run < 7; run++) {
		const start = process.hrtime.bigint();
		for (let i = 0; i < iterations; i++) fn();
		runs.push(Number(process.hrtime.bigint() - start) / iterations);
	}
	return Math.round(runs.sort((a, b) => a - b)[3]);
}

const route = (pathname) => ({ headers: {}, pathname, url: pathname });

function validatorFor(cfg) {
	return createMCPBearerValidator({ getConfig: () => cfg, keyStore, logger: silent, emitAudit() {} });
}

async function timeAbstain(cfg, pathname) {
	const validator = validatorFor(cfg);
	if (validator(operationToken, route(pathname)) !== undefined) throw new Error(`no abstain on ${pathname}`);
	return medianSync(() => validator(operationToken, route(pathname)), 2_000_000);
}

async function timeAccept(cfg, token, pathname) {
	const validator = validatorFor(cfg);
	if ((await validator(token, route(pathname)))?.username !== 'alice') throw new Error(`no accept on ${pathname}`);
	return median(() => validator(token, route(pathname)), 100_000);
}

async function timeGuarded(cfg, token, pathname, resource) {
	const wrapped = withMCPAuth(() => ({ status: 200 }), {
		getConfig: () => cfg,
		keyStore,
		logger: silent,
		resolveUser: false,
		...(resource ? { resource } : {}),
	});
	const request = () => ({
		headers: { authorization: `Bearer ${token}`, host: 'as.example.com' },
		pathname,
		url: pathname,
		method: 'POST',
	});
	const next = () => ({ status: 404 });
	if ((await wrapped(request(), next))?.status !== 200) throw new Error(`withMCPAuth refused ${pathname}`);
	return median(() => wrapped(request(), next), 100_000);
}

const defaultToken = mint(RESOURCE);
const distinct = [];
for (const count of [0, 1, 20, 100]) {
	const paths = Array.from({ length: count }, (_, i) => `/r${i}`);
	const cfg = config(paths);
	distinct.push({
		'additional resources': count,
		'validator, non-MCP route': await timeAbstain(cfg, '/SomeTable/1'),
		'validator, default token': await timeAccept(cfg, defaultToken, '/mcp'),
		'withMCPAuth, warm': await timeGuarded(cfg, defaultToken, '/mcp'),
		'withMCPAuth, warm, injected list': await timeGuarded(config(paths, undefined, false), defaultToken, '/mcp'),
	});
}
console.log('Each resource on its own first path segment (/r0, /r1, ...)');
console.table(distinct);

if (normalizeAdditionalResources) {
	const shared = [];
	for (const count of [1, 20, 100]) {
		const paths = Array.from({ length: count }, (_, i) => `/apps/r${i}`);
		const cfg = config(paths);
		const last = `${ISSUER}${paths.at(-1)}`;
		shared.push({
			'resources under /apps': count,
			'validator, /apps route no resource owns': await timeAbstain(cfg, '/apps/other/1'),
			'validator, last resource token': await timeAccept(cfg, mint(last), `${paths.at(-1)}/x`),
		});
	}
	console.log('Resources sharing one first path segment (/apps/r0, /apps/r1, ...)');
	console.table(shared);

	const allowlists = [];
	for (const size of [2, 100, 1000]) {
		const clientIds = [...Array.from({ length: size - 1 }, (_, i) => `client-${i}`), 'native-app'];
		const cfg = config(['/app'], clientIds);
		const token = mint(`${ISSUER}/app`);
		allowlists.push({
			'clientIds (token client last)': size,
			'validator, additional resource token': await timeAccept(cfg, token, '/app/x'),
			'withMCPAuth, warm': await timeGuarded(cfg, token, '/app/x', `${ISSUER}/app`),
		});
	}
	console.log('One additional resource with a growing client allowlist');
	console.table(allowlists);
}
