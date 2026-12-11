import { createHash, timingSafeEqual } from 'node:crypto';
import { AccessDeniedError } from './access-jwt.js';

const digest = (value) => createHash('sha256').update(value).digest();

// For a trusted MCP gateway (e.g. MetaMCP) on a private network: a shared
// bearer token stands in for the Cloudflare Access assertion.
export class StaticTokenValidator {
  header = 'Authorization';

  constructor({ token, email }) {
    this.expected = digest(token);
    this.email = email.trim().toLowerCase();
  }

  async validate(authorization) {
    const match = /^Bearer\s+(.+)$/i.exec(authorization || '');
    if (!match) throw new AccessDeniedError('missing_bearer_token');
    if (!timingSafeEqual(digest(match[1].trim()), this.expected)) {
      throw new AccessDeniedError('invalid_bearer_token');
    }
    return { email: this.email };
  }
}
