import React from "react";

interface RiskBadgeProps {
  level: string;
  score?: number | null;
}

const STYLES: Record<string, string> = {
  critical: "bg-red-950/60 text-red-400 border-red-800/60",
  high: "bg-orange-950/60 text-orange-400 border-orange-800/60",
  medium: "bg-amber-950/50 text-amber-400 border-amber-800/50",
  low: "bg-emerald-950/50 text-emerald-400 border-emerald-800/50",
};

export const RiskBadge: React.FC<RiskBadgeProps> = ({ level, score }) => {
  const key = (level || "low").toLowerCase();
  const cls = STYLES[key] || STYLES.low;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono font-medium uppercase tracking-wide border ${cls}`}>
      <span className="w-1.5 h-1.5 rounded-sm bg-current" />
      {level}
      {score !== undefined && score !== null ? ` ${score.toFixed(1)}` : ""}
    </span>
  );
};
