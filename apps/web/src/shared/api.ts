import { useEffect, useRef, useState } from 'react';
import type { BankEvent, BankConfig, Level } from '@mydos/protocol';
import type { DeviceIdentity, Storage } from '@mydos/client';

/** Same-origin API (the bank serves the app), so relative URLs work in dev and prod. */
export const api = {
  async panelState<T = unknown>(): Promise<T> {
    return (await fetch('/panel/state')).json();
  },
  async panel(action: string, body?: unknown): Promise<unknown> {
    return (await fetch(`/panel/${action}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) })).json();
  },
  async setLevel(level: Level) {
    return api.panel('level', { level });
  },
  async setConfig(patch: Partial<BankConfig>) {
    return api.panel('config', patch);
  },
};

/** Oscar console API (proxied to :9090 in dev, or same host in the demo). */
const OSCAR_BASE = (import.meta as { env?: Record<string, string> }).env?.VITE_OSCAR ?? '';
export const oscarApi = {
  async state<T = unknown>(): Promise<T> {
    return (await fetch(`${OSCAR_BASE}/oscar/state`)).json();
  },
  async post(action: string, body?: unknown): Promise<unknown> {
    return (await fetch(`${OSCAR_BASE}/oscar/${action}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) })).json();
  },
};

/** Subscribe to a server-sent-events stream and keep the last `max` messages. */
export function useEventStream(url: string, max = 300): BankEvent[] {
  const [events, setEvents] = useState<BankEvent[]>([]);
  useEffect(() => {
    const es = new EventSource(url);
    es.onmessage = (m) => {
      try {
        const e = JSON.parse(m.data) as BankEvent;
        setEvents((prev) => {
          if (e.title.startsWith('— log cleared')) return [];
          const next = [...prev, e];
          return next.length > max ? next.slice(-max) : next;
        });
      } catch {
        /* ignore */
      }
    };
    return () => es.close();
  }, [url, max]);
  return events;
}

/** Poll a JSON endpoint on an interval (panel/oscar state). */
export function usePoll<T>(fn: () => Promise<T>, ms = 1500): [T | null, () => void] {
  const [data, setData] = useState<T | null>(null);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const refresh = () => fnRef.current().then(setData).catch(() => {});
  useEffect(() => {
    refresh();
    const id = setInterval(refresh, ms);
    return () => clearInterval(id);
  }, [ms]);
  return [data, refresh];
}

/** localStorage-backed device identity for the bank client. */
export function browserStorage(key = 'mydos.device'): Storage {
  return {
    load(): DeviceIdentity | null {
      try {
        const raw = localStorage.getItem(key);
        return raw ? (JSON.parse(raw) as DeviceIdentity) : null;
      } catch {
        return null;
      }
    },
    save(id: DeviceIdentity) {
      localStorage.setItem(key, JSON.stringify(id));
    },
    clear() {
      localStorage.removeItem(key);
    },
  };
}
