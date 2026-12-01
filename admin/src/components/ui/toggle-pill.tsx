"use client";

import { useT } from "@/i18n/client";
import { cn } from "@/lib/utils";

// A boolean setting: a switch (track + thumb) with its state written next to
// it, so it reads as a control and not as a status badge. A switch for screen
// readers too (role="switch", aria-checked). Without onCheckedChange (a form
// locked for this admin) it shows the value, dimmed; a value that is only
// displayed (a table) is a Badge, not this.
function TogglePill({
  checked,
  onCheckedChange,
  onLabel,
  offLabel,
  disabled,
  label,
  className,
}: {
  checked: boolean;
  onCheckedChange?: (v: boolean) => void;
  onLabel?: string;
  offLabel?: string;
  disabled?: boolean;
  /** Accessible name when no visible label points at it. */
  label?: string;
  className?: string;
}) {
  const { t } = useT();
  const live = !!onCheckedChange && !disabled;
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onCheckedChange?.(!checked)}
      className={cn(
        "group inline-flex shrink-0 items-center gap-2 rounded-full outline-none focus-visible:ring-[3px] focus-visible:ring-accent-soft disabled:cursor-not-allowed",
        live ? "cursor-pointer" : "cursor-default opacity-60",
        className,
      )}
    >
      {/* Track: text-muted when off, accent when on: 3:1 at least against the surface (WCAG 1.4.11). */}
      <span
        aria-hidden
        className={cn(
          "relative inline-flex h-5 w-9 rounded-full transition-colors duration-150",
          checked ? "bg-accent" : "bg-text-muted",
        )}
      >
        <span
          className={cn(
            "absolute top-0.5 left-0.5 size-4 rounded-full bg-white shadow-sm transition-transform duration-150 ease-out motion-reduce:transition-none",
            checked && "translate-x-4",
          )}
        />
      </span>
      <span className={cn("text-[12px] font-semibold", checked ? "text-accent" : "text-text-secondary")}>
        {checked ? (onLabel ?? t("toggle.on", "On")) : (offLabel ?? t("toggle.off", "Off"))}
      </span>
    </button>
  );
}

export { TogglePill };
