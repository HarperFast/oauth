/**
 * mcp.sessionLogin fixture app: a password sign-in that establishes a Harper
 * cookie session (the host application's own login), and /mcp and /app routes
 * guarded by withMCPAuth that echo who the bearer token belongs to.
 */
import { server } from 'harper';
import { withMCPAuth } from '@harperfast/oauth';

export class SignIn extends Resource {
	allowCreate() {
		return true;
	}

	async post(data) {
		await this.getContext().login(data.username, data.password);
		return { ok: true };
	}
}

function whoAmI(request) {
	return {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({
			sub: request.mcp?.sub ?? null,
			aud: request.mcp?.aud ?? null,
			user: request.user?.username ?? null,
		}),
	};
}

server.http(withMCPAuth(whoAmI), { urlPath: '/mcp' });
server.http(withMCPAuth(whoAmI, { resource: 'https://mcp.test/app' }), { urlPath: '/app' });
