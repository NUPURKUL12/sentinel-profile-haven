import { Code2, ShieldCheck } from "lucide-react";

export function SentinelBrand({ compact = false }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2.5">
      <span className="brand-mark" aria-hidden="true">
        <ShieldCheck className="brand-shield" />
        <Code2 className="brand-code" />
      </span>
      {!compact && (
        <span className="font-display text-base font-semibold tracking-normal text-foreground">
          Sentinel<span className="text-accent-cyan">AI</span>
        </span>
      )}
    </span>
  );
}