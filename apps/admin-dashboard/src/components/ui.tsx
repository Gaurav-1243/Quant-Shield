import { useState, type ReactNode } from "react";

export function Card({ title, actions, children, className }: { title?: string; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className ?? ""}`}>
      {(title || actions) && (
        <header className="card-head">
          {title && <h2>{title}</h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Badge({ value }: { value: string }) {
  const key = value.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  return <span className={`badge badge-${key}`}>{value}</span>;
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: string; tone?: "good" | "warn" | "bad" }) {
  return (
    <div className={`stat ${tone ? `stat-${tone}` : ""}`}>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

export function Timestamp({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="muted">—</span>;
  const date = new Date(value);
  return <span title={date.toISOString()}>{date.toLocaleString()}</span>;
}

export function EventChart({ series }: { series: Array<{ hour: string; events: number; high_severity: number }> }) {
  const max = Math.max(1, ...series.map((point) => point.events));
  const width = 720;
  const height = 140;
  const barWidth = series.length ? width / series.length : width;
  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="chart" role="img" aria-label="Security events per hour over the last 24 hours">
      {series.map((point, index) => {
        const total = (point.events / max) * (height - 24);
        const high = (point.high_severity / max) * (height - 24);
        return (
          <g key={point.hour}>
            <rect x={index * barWidth + 1} y={height - total - 4} width={Math.max(barWidth - 3, 2)} height={total} className="chart-total" rx={2} />
            {high > 0 && (
              <rect x={index * barWidth + 1} y={height - total - 4} width={Math.max(barWidth - 3, 2)} height={Math.max(high, 2)} className="chart-high" rx={2} />
            )}
            <title>{`${new Date(point.hour).toLocaleString()}: ${point.events} events, ${point.high_severity} high severity`}</title>
          </g>
        );
      })}
      <line x1={0} y1={height - 3} x2={width} y2={height - 3} className="chart-axis" />
    </svg>
  );
}

export function ConfirmButton({
  label,
  confirmLabel,
  onConfirm,
  disabled,
  className,
}: {
  label: string;
  confirmLabel?: string;
  onConfirm: () => Promise<void> | void;
  disabled?: boolean;
  className?: string;
}) {
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <button
      type="button"
      className={className ?? "btn btn-small"}
      disabled={disabled || busy}
      onClick={async () => {
        if (!armed) {
          setArmed(true);
          setTimeout(() => setArmed(false), 4000);
          return;
        }
        setBusy(true);
        try {
          await onConfirm();
        } finally {
          setBusy(false);
          setArmed(false);
        }
      }}
    >
      {busy ? "Working…" : armed ? confirmLabel ?? "Confirm?" : label}
    </button>
  );
}
