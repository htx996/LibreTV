import { afterEach, describe, expect, it, vi } from 'vitest';
import { guardRequest } from './api-guard';
import { SESSION_COOKIE, signSession } from './auth';
import { GET as status } from '../app/api/status/route';

const request = () => new Request('http://localhost/api/status');

describe('authentication modes', () => {
  afterEach(() => vi.unstubAllEnvs());

  it('permits access and reports verified in explicit anonymous mode', async () => {
    vi.stubEnv('DISABLE_AUTH', 'true');
    vi.stubEnv('PASSWORD', '');
    expect(guardRequest(request())).toBeNull();
    expect(await (await status(request())).json()).toMatchObject({
      authDisabled: true, passwordRequired: false, verified: true,
    });
  });

  it('fails closed when password is absent and anonymous mode is disabled', async () => {
    vi.stubEnv('DISABLE_AUTH', 'false');
    vi.stubEnv('PASSWORD', '');
    expect(guardRequest(request())?.status).toBe(503);
    expect(await (await status(request())).json()).toMatchObject({
      authDisabled: false, passwordRequired: false, verified: false,
    });
  });

  it('requires a signed session in password mode', async () => {
    vi.stubEnv('DISABLE_AUTH', 'false');
    vi.stubEnv('PASSWORD', 'test-password');
    expect(guardRequest(request())?.status).toBe(401);
    const req = new Request('http://localhost/api/status', { headers: { cookie: `${SESSION_COOKIE}=${signSession().token}` } });
    expect(guardRequest(req)).toBeNull();
    expect(await (await status(req)).json()).toMatchObject({
      authDisabled: false, passwordRequired: true, verified: true,
    });
  });
});
