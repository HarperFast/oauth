/**
 * Integration test: MCP authorization through the application's own session
 * (mcp.sessionLogin), against a real Harper with no upstream providers.
 *
 * Proves what unit tests mock: Harper core resolves the cookie session a
 * password sign-in created on a top-level authorize GET (no Origin, so the
 * cookie name derives from Host) and on the confirm POST (Origin), and the
 * resulting code redeems to a token for that user on a withMCPAuth route; and
 * that an additional resource (/app) admits only its static first-party client,
 * whose token works on /app alone. Requests go through node:http so the Host header can be the issuer's host,
 * as a browser on that origin would send it.
 */

import { suite, test, before, after } from 'node:test';
import { strictEqual, ok, match } from 'node:assert/strict';
import { request as httpRequest } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { join, dirname } from 'node:path';
import { createRequire } from 'node:module';
import {
	setupHarperWithFixture,
	teardownHarper,
	sendOperation,
	type ContextWithHarper,
} from '@harperfast/integration-testing';

const require = createRequire(import.meta.url);
const fixturePath = join(import.meta.dirname, 'fixtures', 'mcp-session-login-app');
const ISSUER = 'https://mcp.test';
const USERNAME = 'session-user';
const PASSWORD = randomBytes(12).toString('hex');
const REDIRECT_URI = 'http://127.0.0.1:19998/cb';
const APP_RESOURCE = `${ISSUER}/app`;
const NATIVE_CLIENT_ID = 'native-test-app';
const NATIVE_REDIRECT_URI = 'http://127.0.0.1:19997/cb';

interface Reply {
	status: number;
	headers: Record<string, string | string[] | undefined>;
	body: string;
}

function send(
	base: string,
	method: string,
	path: string,
	{ headers = {}, body }: { headers?: Record<string, string>; body?: string } = {}
): Promise<Reply> {
	const url = new URL(path, base);
	return new Promise((resolve, reject) => {
		const req = httpRequest(
			{
				host: url.hostname,
				port: url.port,
				method,
				path: url.pathname + url.search,
				headers: { host: 'mcp.test', ...headers, ...(body ? { 'content-length': Buffer.byteLength(body) } : {}) },
			},
			(res) => {
				let text = '';
				res.setEncoding('utf8');
				res.on('data', (chunk) => (text += chunk));
				res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: text }));
			}
		);
		req.on('error', reject);
		if (body) req.write(body);
		req.end();
	});
}

/** name=value pairs from Set-Cookie headers, for a Cookie header. */
function cookiesFrom(reply: Reply): string[] {
	const setCookie = reply.headers['set-cookie'];
	return (Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : []).map((cookie) => cookie.split(';')[0]);
}

async function registerClient(base: string): Promise<string> {
	const register = await send(base, 'POST', '/oauth/mcp/register', {
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({ redirect_uris: [REDIRECT_URI], client_name: 'Session test client' }),
	});
	strictEqual(register.status, 201, register.body);
	return JSON.parse(register.body).client_id;
}

function authorizePathFor(clientId: string, redirectUri: string, resource: string, verifier: string): string {
	return (
		'/oauth/mcp/authorize?' +
		new URLSearchParams({
			response_type: 'code',
			client_id: clientId,
			redirect_uri: redirectUri,
			code_challenge: createHash('sha256').update(verifier).digest('base64url'),
			code_challenge_method: 'S256',
			resource,
			state: 'client-state',
		}).toString()
	);
}

async function signIn(base: string): Promise<string[]> {
	const reply = await send(base, 'POST', '/SignIn', {
		headers: { 'content-type': 'application/json', 'origin': ISSUER },
		body: JSON.stringify({ username: USERNAME, password: PASSWORD }),
	});
	strictEqual(reply.status, 200, reply.body);
	return cookiesFrom(reply);
}

/** Show the consent page to a signed-in browser and approve it; the code from the callback. */
async function consentAndApprove(base: string, authorizePath: string, sessionCookies: string[]): Promise<string> {
	const consent = await send(base, 'GET', authorizePath, { headers: { cookie: sessionCookies.join('; ') } });
	strictEqual(consent.status, 200, consent.body);
	const token = consent.body.match(/name="consent_token" value="([^"]+)"/)?.[1];
	ok(token, 'consent page carries a consent token');
	const approved = await send(base, 'POST', '/oauth/mcp/confirm', {
		headers: {
			'content-type': 'application/x-www-form-urlencoded',
			'origin': ISSUER,
			'cookie': [...sessionCookies, ...cookiesFrom(consent)].join('; '),
		},
		body: new URLSearchParams({ consent_token: token!, decision: 'approve' }).toString(),
	});
	strictEqual(approved.status, 302, approved.body);
	const code = new URL(String(approved.headers.location)).searchParams.get('code');
	ok(code, 'redirect carries a code');
	return code!;
}

async function redeem(
	base: string,
	fields: { code: string; clientId: string; redirectUri: string; verifier: string; resource: string }
): Promise<string> {
	const reply = await send(base, 'POST', '/oauth/mcp/token', {
		headers: { 'content-type': 'application/x-www-form-urlencoded' },
		body: new URLSearchParams({
			grant_type: 'authorization_code',
			code: fields.code,
			redirect_uri: fields.redirectUri,
			client_id: fields.clientId,
			code_verifier: fields.verifier,
			resource: fields.resource,
		}).toString(),
	});
	strictEqual(reply.status, 200, reply.body);
	return JSON.parse(reply.body).access_token;
}

suite('MCP sessionLogin: password session → consent → token', (ctx: ContextWithHarper) => {
	before(async () => {
		await setupHarperWithFixture(ctx, fixturePath, {
			harperBinPath: join(dirname(require.resolve('harper')), 'bin', 'harper.js'),
			config: { logging: { stdStreams: true } },
		});
		await sendOperation(ctx.harper, {
			operation: 'add_user',
			username: USERNAME,
			password: PASSWORD,
			active: true,
			role: 'super_user',
		});
	});

	after(async () => {
		await teardownHarper(ctx);
	});

	test('authorizes a client for the signed-in user, once', async () => {
		const base = ctx.harper.httpURL;
		const clientId = await registerClient(base);
		const verifier = randomBytes(32).toString('base64url');
		const authorizePath = authorizePathFor(clientId, REDIRECT_URI, `${ISSUER}/mcp`, verifier);

		const signedOut = await send(base, 'GET', authorizePath);
		strictEqual(signedOut.status, 302, signedOut.body);
		match(String(signedOut.headers.location), /^\/sign-in\?return=%2Foauth%2Fmcp%2Fauthorize%3F/);

		const sessionCookies = await signIn(base);
		ok(
			sessionCookies.some((cookie) => cookie.startsWith('mcp_test-hdb-session=')),
			String(sessionCookies)
		);

		const consent = await send(base, 'GET', authorizePath, { headers: { cookie: sessionCookies.join('; ') } });
		strictEqual(consent.status, 200, consent.body);
		match(consent.body, new RegExp(`Signed in as <strong>${USERNAME}</strong>`));
		const token = consent.body.match(/name="consent_token" value="([^"]+)"/)?.[1];
		ok(token, 'consent page carries a consent token');
		const cookies = [...sessionCookies, ...cookiesFrom(consent)].join('; ');

		const approve = (origin: string) =>
			send(base, 'POST', '/oauth/mcp/confirm', {
				headers: { 'content-type': 'application/x-www-form-urlencoded', origin, 'cookie': cookies },
				body: new URLSearchParams({ consent_token: token!, decision: 'approve' }).toString(),
			});

		strictEqual((await approve('https://evil.test')).status, 400);
		const approved = await approve(ISSUER);
		strictEqual(approved.status, 302, approved.body);
		const callback = new URL(String(approved.headers.location));
		strictEqual(callback.origin + callback.pathname, REDIRECT_URI);
		strictEqual(callback.searchParams.get('state'), 'client-state');
		const code = callback.searchParams.get('code');
		ok(code, 'redirect carries a code');
		strictEqual((await approve(ISSUER)).status, 400, 'a consent approves once');

		// On a non-default port, Host and Origin both carry the port, so the cookie set under the
		// sign-in's Origin is found again on a top-level authorize GET that has only Host.
		const portedSignIn = await send(base, 'POST', '/SignIn', {
			headers: { 'content-type': 'application/json', 'origin': 'http://mcp.test:8443', 'host': 'mcp.test:8443' },
			body: JSON.stringify({ username: USERNAME, password: PASSWORD }),
		});
		strictEqual(portedSignIn.status, 200, portedSignIn.body);
		const portedConsent = await send(base, 'GET', authorizePath, {
			headers: { host: 'mcp.test:8443', cookie: cookiesFrom(portedSignIn).join('; ') },
		});
		strictEqual(portedConsent.status, 200, 'a ported origin finds its session on the authorize GET');

		const accessToken = await redeem(base, {
			code: code!,
			clientId,
			redirectUri: REDIRECT_URI,
			verifier,
			resource: `${ISSUER}/mcp`,
		});

		const mcp = await send(base, 'GET', '/mcp', { headers: { authorization: `Bearer ${accessToken}` } });
		strictEqual(mcp.status, 200, mcp.body);
		strictEqual(JSON.parse(mcp.body).sub, USERNAME);
	});

	test('an additional resource admits only its listed client, and its token works only there', async () => {
		const base = ctx.harper.httpURL;
		const prm = await send(base, 'GET', '/.well-known/oauth-protected-resource/app');
		strictEqual(prm.status, 200, prm.body);
		strictEqual(JSON.parse(prm.body).resource, APP_RESOURCE);

		const sessionCookies = await signIn(base);
		const thirdParty = await registerClient(base);
		const refused = await send(base, 'GET', authorizePathFor(thirdParty, REDIRECT_URI, APP_RESOURCE, 'x'.repeat(43)), {
			headers: { cookie: sessionCookies.join('; ') },
		});
		strictEqual(refused.status, 302, refused.body);
		const refusal = new URL(String(refused.headers.location));
		strictEqual(refusal.origin + refusal.pathname, REDIRECT_URI);
		strictEqual(refusal.searchParams.get('error'), 'invalid_target');

		const verifier = randomBytes(32).toString('base64url');
		const code = await consentAndApprove(
			base,
			authorizePathFor(NATIVE_CLIENT_ID, NATIVE_REDIRECT_URI, APP_RESOURCE, verifier),
			sessionCookies
		);
		const appToken = await redeem(base, {
			code,
			clientId: NATIVE_CLIENT_ID,
			redirectUri: NATIVE_REDIRECT_URI,
			verifier,
			resource: APP_RESOURCE,
		});
		const app = await send(base, 'GET', '/app/clusters', { headers: { authorization: `Bearer ${appToken}` } });
		strictEqual(app.status, 200, app.body);
		strictEqual(JSON.parse(app.body).aud, APP_RESOURCE);
		strictEqual(JSON.parse(app.body).sub, USERNAME);
		const appOnMcp = await send(base, 'GET', '/mcp', { headers: { authorization: `Bearer ${appToken}` } });
		strictEqual(appOnMcp.status, 401, appOnMcp.body);

		const mcpVerifier = randomBytes(32).toString('base64url');
		const mcpCode = await consentAndApprove(
			base,
			authorizePathFor(thirdParty, REDIRECT_URI, `${ISSUER}/mcp`, mcpVerifier),
			sessionCookies
		);
		const mcpToken = await redeem(base, {
			code: mcpCode,
			clientId: thirdParty,
			redirectUri: REDIRECT_URI,
			verifier: mcpVerifier,
			resource: `${ISSUER}/mcp`,
		});
		const mcpOnApp = await send(base, 'GET', '/app/clusters', { headers: { authorization: `Bearer ${mcpToken}` } });
		strictEqual(mcpOnApp.status, 401, mcpOnApp.body);
	});
});
