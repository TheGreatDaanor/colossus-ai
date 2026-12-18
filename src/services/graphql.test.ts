import { describe, expect, it } from 'vitest';
import { probeHost } from './graphql.js';

type Sent = { url: string; method: string; body: string };

// A fake GraphQL host: `routes` maps a path to a function from the request body to a
// JSON response. Paths it doesn't know answer 404. Every request is recorded.
function fakeHost(routes: Record<string, (query: string) => unknown>) {
  const sent: Sent[] = [];
  const fetch = async (url: string, init: RequestInit): Promise<Response> => {
    const body = String(init.body ?? '');
    sent.push({ url, method: init.method ?? 'GET', body });
    const handler = routes[new URL(url).pathname];
    if (handler === undefined) return new Response('not found', { status: 404 });
    const { query } = JSON.parse(body) as { query: string };
    return Response.json(handler(query));
  };
  return { fetch, sent };
}

const introspectionEnabled = (query: string) =>
  query.includes('__schema')
    ? {
        data: {
          __schema: {
            queryType: { name: 'Query' },
            mutationType: { name: 'Mutation' },
            types: [{ name: 'Query' }, { name: 'Mutation' }, { name: 'User' }],
          },
        },
      }
    : { data: { __typename: 'Query' } };

describe('probeHost', () => {
  it('reports introspection enabled at /graphql with body-free counts as evidence', async () => {
    const host = fakeHost({ '/graphql': introspectionEnabled });

    const result = await probeHost(new URL('https://api.example.com/'), host.fetch);

    expect(result.endpoint).toEqual({
      url: 'https://api.example.com/graphql',
      detectedBy: 'typename',
      introspection: 'enabled',
      evidence: {
        kind: 'graphql-introspection',
        url: 'https://api.example.com/graphql',
        queryType: 'Query',
        typeCount: 3,
        mutationsExposed: true,
      },
    });
  });

  it('moves past non-GraphQL paths to find an endpoint later in the list', async () => {
    const host = fakeHost({ '/api/v1/graphql': introspectionEnabled });

    const result = await probeHost(new URL('https://api.example.com/'), host.fetch);

    expect(result.endpoint?.url).toBe('https://api.example.com/api/v1/graphql');
  });

  // The guarantee that makes probing safe in passive mode: nothing but the two fixed
  // read-only queries is ever sent. If this fails, someone added an operation, and
  // ADR 0003 needs revisiting before the test does.
  it('sends only the two fixed read-only queries, as POSTs, and stops at the first hit', async () => {
    const host = fakeHost({ '/graphql': introspectionEnabled, '/api/graphql': introspectionEnabled });

    await probeHost(new URL('https://api.example.com/'), host.fetch);

    expect(host.sent).toEqual([
      { url: 'https://api.example.com/graphql', method: 'POST', body: '{"query":"{__typename}"}' },
      {
        url: 'https://api.example.com/graphql',
        method: 'POST',
        body: '{"query":"{__schema{queryType{name} mutationType{name} types{name}}}"}',
      },
    ]);
  });

  it('keeps probing when a path fails with a network error', async () => {
    const host = fakeHost({ '/api/graphql': introspectionEnabled });
    const flaky = async (url: string, init: RequestInit) => {
      if (new URL(url).pathname === '/graphql') throw new Error('connection reset');
      return host.fetch(url, init);
    };

    const result = await probeHost(new URL('https://api.example.com/'), flaky);

    expect(result.endpoint?.url).toBe('https://api.example.com/api/graphql');
  });

  it('finds no endpoint on a host that serves no GraphQL', async () => {
    const host = fakeHost({});

    const result = await probeHost(new URL('https://www.example.com/'), host.fetch);

    expect(result.endpoint).toBeNull();
    expect(host.sent.map((r) => new URL(r.url).pathname)).toEqual([
      '/graphql',
      '/api/graphql',
      '/v1/graphql',
      '/api/v1/graphql',
    ]);
  });

  describe('when introspection does not succeed after detection', () => {
    // Detection by `__typename` always succeeds here; only the introspection request
    // gets the response under test.
    function hostWhoseIntrospection(answer: () => Promise<Response>) {
      return async (url: string, init: RequestInit): Promise<Response> => {
        if (new URL(url).pathname !== '/graphql') return new Response('not found', { status: 404 });
        const { query } = JSON.parse(String(init.body)) as { query: string };
        return query.includes('__schema') ? answer() : Response.json({ data: { __typename: 'Query' } });
      };
    }

    const probe = (answer: () => Promise<Response>) =>
      probeHost(new URL('https://api.example.com/'), hostWhoseIntrospection(answer));

    it('reports disabled when the server answers with GraphQL errors and no __schema', async () => {
      const result = await probe(async () =>
        Response.json({ errors: [{ message: 'GraphQL introspection is not allowed' }] }),
      );

      expect(result.endpoint).toEqual({
        url: 'https://api.example.com/graphql',
        detectedBy: 'typename',
        introspection: 'disabled',
      });
    });

    it('reports unavailable (timeout) when the introspection request times out', async () => {
      const result = await probe(async () => {
        throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
      });

      expect(result.endpoint).toMatchObject({ introspection: 'unavailable', reason: 'timeout' });
    });

    it('reports unavailable (network-error) when the connection fails', async () => {
      const result = await probe(async () => {
        throw new TypeError('fetch failed');
      });

      expect(result.endpoint).toMatchObject({ introspection: 'unavailable', reason: 'network-error' });
    });

    it('reports unavailable (server-error) on a 5xx, even with a GraphQL-looking body', async () => {
      const result = await probe(async () => Response.json({ errors: [{ message: 'boom' }] }, { status: 503 }));

      expect(result.endpoint).toMatchObject({ introspection: 'unavailable', reason: 'server-error' });
    });

    it('reports unavailable (response-too-large) past the 1 MB cap, without parsing the body', async () => {
      // Valid JSON that would read as "enabled" if it were parsed at all.
      const padding = 'x'.repeat(1024 * 1024);
      const result = await probe(async () =>
        Response.json({ data: { __schema: { queryType: { name: 'Query' }, types: [] } }, padding }),
      );

      expect(result.endpoint).toMatchObject({ introspection: 'unavailable', reason: 'response-too-large' });
      expect(result.endpoint?.evidence).toBeUndefined();
    });
  });
});
