// Oscar's own SSE hub for the attacker console. Same shape/pattern as the bank's
// EventHub (apps/server/src/events.ts) but it carries "OscarEvent" — intercepted
// request/response pairs — instead of protocol BankEvents.

import type { ServerResponse } from 'node:http';

export interface OscarEvent {
  id: number;
  t: number;
  /** Direction of the message Oscar is looking at, or 'info' for a console-only note. */
  direction: 'req' | 'res' | 'info';
  level: number;
  /** Request path, e.g. /api/rpc. */
  path: string;
  /** Short human summary, e.g. "transfer 100.00 -> MYD-1002". */
  summary: string;
  /** Rule ids that fired on this message (empty if only observed). */
  fired: string[];
  /** The envelope/body before any rule ran. */
  before: unknown;
  /** The envelope/body after the rule pipeline (== before if nothing fired). */
  after: unknown;
}

const RING_SIZE = 200;

export class OscarEventHub {
  private clients = new Set<ServerResponse>();
  private seq = 0;
  private ring: OscarEvent[] = [];

  get log(): OscarEvent[] {
    return this.ring;
  }

  subscribe(res: ServerResponse): void {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'Access-Control-Allow-Origin': '*',
    });
    res.write(`retry: 1000\n`);
    for (const e of this.ring) res.write(`data: ${JSON.stringify(e)}\n\n`);
    this.clients.add(res);
    res.on('close', () => this.clients.delete(res));
  }

  emit(e: Omit<OscarEvent, 'id' | 't'>): OscarEvent {
    const full: OscarEvent = { ...e, id: ++this.seq, t: Date.now() };
    this.ring.push(full);
    if (this.ring.length > RING_SIZE) this.ring.shift();
    const line = `data: ${JSON.stringify(full)}\n\n`;
    for (const c of this.clients) c.write(line);
    return full;
  }

  clear(): void {
    this.ring = [];
  }
}
