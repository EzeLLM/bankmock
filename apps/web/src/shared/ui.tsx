import type { ReactNode } from 'react';
import type { Check } from '@mydos/protocol';

export function Logo({ size = 28 }: { size?: number }) {
  return <img src="/icon.svg" width={size} height={size} alt="MyDos" style={{ borderRadius: size * 0.28, display: 'block' }} />;
}

export function Spinner({ size = 18 }: { size?: number }) {
  return (
    <span
      style={{
        width: size,
        height: size,
        // currentColor so the spinner is visible on both light and dark surfaces.
        border: `2px solid color-mix(in srgb, currentColor 25%, transparent)`,
        borderTopColor: 'currentColor',
        borderRadius: '50%',
        display: 'inline-block',
        animation: 'spin .7s linear infinite',
      }}
    />
  );
}

export function CheckRow({ c }: { c: Check }) {
  return (
    <div className={`checkrow ${c.ok ? 'ok' : 'bad'}`}>
      <span className="checkrow-icon">{c.ok ? '✓' : '✕'}</span>
      <div className="checkrow-body">
        <div className="checkrow-name">
          {c.name}
          {c.ref ? <span className="ref">{c.ref}</span> : null}
        </div>
        {c.detail ? <div className="checkrow-detail">{c.detail}</div> : null}
        {c.formula ? <div className="checkrow-formula mono">{c.formula}</div> : null}
      </div>
    </div>
  );
}

export function Pill({ children, tone = 'neutral' }: { children: ReactNode; tone?: 'neutral' | 'good' | 'bad' | 'warn' | 'info' }) {
  return <span className={`pill pill-${tone}`}>{children}</span>;
}

export function Sheet({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  return (
    <div className="sheet-backdrop" onClick={onClose}>
      <div className="sheet fade-up" onClick={(e) => e.stopPropagation()}>
        <div className="sheet-handle" />
        <div className="sheet-head">
          <h3>{title}</h3>
          <button className="sheet-close" onClick={onClose} aria-label="Close">
            ✕
          </button>
        </div>
        <div className="sheet-body">{children}</div>
      </div>
    </div>
  );
}
