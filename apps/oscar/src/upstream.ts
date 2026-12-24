// Oscar's own outbound calls to the real bank: used by the generic proxy
// forwarder, by the dh-mitm handshake (Oscar runs a second, independent RPC
// exchange as "client" of the real bank), and by the /oscar/replay tool.
// Node's built-in fetch is used here — no new runtime dependency.

export async function rpcToUpstream(upstream: string, level: number, body: unknown): Promise<unknown> {
  const r = await fetch(`${upstream}/api/rpc`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/mydos+json', 'X-MyDos-Level': String(level) },
    body: JSON.stringify(body),
  });
  return r.json();
}

export async function helloUpstream(upstream: string): Promise<unknown> {
  const r = await fetch(`${upstream}/api/hello`);
  return r.json();
}
