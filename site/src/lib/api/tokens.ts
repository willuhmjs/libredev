import { api } from './client';
import type { CreateTokenRequest, CreatedToken, Token } from './types.gen';

/** `POST /users/me/tokens`. The returned secret is shown exactly once. */
export function createToken(input: CreateTokenRequest): Promise<CreatedToken> {
	return api<CreatedToken>('/users/me/tokens', { method: 'POST', body: input });
}

/** `DELETE /tokens/{id}` revokes the token; there is no un-revoke. */
export function deleteToken(id: string): Promise<void> {
	return api<void>(`/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

/** `GET /tokens/{id}` returns one owned token view or the 404 envelope. */
export function getToken(id: string): Promise<Token> {
	return api<Token>(`/tokens/${encodeURIComponent(id)}`);
}
