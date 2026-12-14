/** A segmented pixel meter: `value` from 0 to 1 lights up that share of the blocks. */
export default function Meter({ value, segments = 20, hot = false, inline = false }: {
  value: number; segments?: number; hot?: boolean; inline?: boolean;
}) {
  const lit = Math.round(value * segments);
  return (
    <span className={`meter${hot ? " hot" : ""}${inline ? " inline" : ""}`} role="img" aria-label={`${Math.round(value * 100)}%`}>
      {Array.from({ length: segments }, (_, i) => <i key={i} className={i < lit ? "on" : undefined} />)}
    </span>
  );
}
