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
});
