// Run: npm run build && node --import ./test/helpers/harper-mock.mjs benchmarks/protected-resources.mjs
// Times the paths additional resources touch, at 0, 1, 20 and 100 of them, in nanoseconds per call
// (median of 7 runs): the core Bearer validator abstaining on a non-MCP route and accepting a default-resource
// token, and a withMCPAuth request with a warm verified-token memo. BENCH_ROOT=<checkout> times another build.
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';

const root = process.env.BENCH_ROOT ?? process.cwd();
const load = (path) => import(pathToFileURL(join(root, path)).href);
const { createMCPBearerValidator } = await load('dist/lib/mcp/bearerValidator.js');
const { withMCPAuth } = await load('dist/lib/mcp/withMCPAuth.js');
const { signAccessToken } = await load('dist/lib/mcp/tokenIssuer.js');
const { SIGNING_KEY_ID } = await load('dist/lib/mcp/keyStore.js');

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
const token = signAccessToken(
	{ issuer: ISSUER, subject: 'alice', audience: RESOURCE, clientId: 'client-123', scope: 'mcp', ttlSeconds: 3600 },
	key
).token;
const operationToken = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ username: 'admin' })).toString('base64url')}.sig`;

function config(count) {
	const additionalResources = Array.from({ length: count }, (_, i) => ({
		resource: `${ISSUER}/r${i}`,
		clientIds: ['native-app', 'other-app'],
	}));
	return { enabled: true, issuer: ISSUER, resource: RESOURCE, ...(count > 0 ? { additionalResources } : {}) };
}

async function median(fn, iterations) {
	for (let i = 0; i < iterations / 5; i++) await fn();
	const runs = [];
	for (let run = 0; run < 7; run++) {
		const start = process.hrtime.bigint();
		for (let i = 0; i < iterations; i++) await fn();
		runs.push(Number(process.hrtime.bigint() - start) / iterations);
	}
	return runs.sort((a, b) => a - b)[3];
}

function medianSync(fn, iterations) {
	for (let i = 0; i < iterations / 5; i++) fn();
	const runs = [];
	for (let run = 0; run < 7; run++) {
		const start = process.hrtime.bigint();
		for (let i = 0; i < iterations; i++) fn();
		runs.push(Number(process.hrtime.bigint() - start) / iterations);
	}
	return runs.sort((a, b) => a - b)[3];
}

const rows = [];
for (const count of [0, 1, 20, 100]) {
	const cfg = config(count);
	const validator = createMCPBearerValidator({ getConfig: () => cfg, keyStore, logger: silent, emitAudit() {} });

	const offRoute = { headers: {}, pathname: '/SomeTable/1', url: '/SomeTable/1' };
	if (validator(operationToken, offRoute) !== undefined) throw new Error('the validator did not abstain');
	const abstain = medianSync(() => validator(operationToken, offRoute), 2_000_000);

	const onMcp = { headers: {}, pathname: '/mcp', url: '/mcp' };
	if ((await validator(token, onMcp))?.username !== 'alice') throw new Error('the validator did not accept');
	const accept = await median(() => validator(token, onMcp), 100_000);

	const wrapped = withMCPAuth(() => ({ status: 200 }), {
		getConfig: () => cfg,
		keyStore,
		logger: silent,
		resolveUser: false,
	});
	const request = () => ({
		headers: { authorization: `Bearer ${token}`, host: 'as.example.com' },
		pathname: '/mcp',
		url: '/mcp',
		method: 'POST',
	});
	const next = () => ({ status: 404 });
	if ((await wrapped(request(), next))?.status !== 200) throw new Error('withMCPAuth did not admit');
	const guarded = await median(() => wrapped(request(), next), 100_000);

	rows.push({
		'additional resources': count,
		'validator, non-MCP route (ns)': Math.round(abstain),
		'validator, default token (ns)': Math.round(accept),
		'withMCPAuth, warm (ns)': Math.round(guarded),
	});
}
console.table(rows);
