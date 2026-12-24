// A tiny SSE hub. The panel and the Oscar console subscribe; the server pushes a
// BankEvent for every step so the class watches the protocol run in real time.

import type { ServerResponse } from 'node:http';
import type { BankEvent } from '@mydos/protocol';

export class EventHub {
  private clients = new Set<ServerResponse>();
  private seq = 0;
  private ring: BankEvent[] = [];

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

  emit(e: Omit<BankEvent, 'id' | 't'>): BankEvent {
    const full: BankEvent = { ...e, id: ++this.seq, t: Date.now() };
    this.ring.push(full);
    if (this.ring.length > 400) this.ring.shift();
    const line = `data: ${JSON.stringify(full)}\n\n`;
    for (const c of this.clients) c.write(line);
    return full;
  }

  clear(): void {
    this.ring = [];
    this.emit({ level: 0, kind: 'info', title: '— log cleared —' });
  }
}
