"use client";

import { useEffect, useId, useState } from "react";
import { Input } from "@/components/ui/input";
import { useT } from "@/i18n/client";
import { suggestKeys } from "@/lib/user-form";
import type { AttributeKey } from "@/lib/types";
import { cn } from "@/lib/utils";

/**
 * A text input that is also the search box of a list of the keys already in
 * use (most used first). Picking one fills the input; typing something the
 * list does not have simply makes a new key.
 */
export function KeyCombobox({
  value,
  onChange,
  options,
  taken,
  label,
  placeholder,
  className,
  autoFocus,
}: {
  readonly value: string;
  readonly onChange: (next: string) => void;
  readonly options: AttributeKey[];
  /** Keys already on this user: not offered again. */
  readonly taken: string[];
  readonly label: string;
  readonly placeholder?: string;
  readonly className?: string;
  readonly autoFocus?: boolean;
}) {
  const { t } = useT();
  const listId = useId();
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const shown = suggestKeys(options, value, taken);
  const isNew = value.trim() !== "" && !options.some((o) => o.key === value.trim());
  const visible = open && (shown.length > 0 || isNew);

  // The drawer (Radix Dialog) hears Escape on document in the capture phase,
  // before this input does: while the list is open, catch it on window, which
  // comes first, so Escape closes the list and not the drawer.
  useEffect(() => {
    if (!visible) return;
    const onEscape = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      e.preventDefault(); // a search input would also clear itself
      setOpen(false);
    };
    window.addEventListener("keydown", onEscape, true);
    return () => window.removeEventListener("keydown", onEscape, true);
  }, [visible]);

  const pick = (key: string) => {
    onChange(key);
    setOpen(false);
    setActive(-1);
  };

  return (
    <div className={cn("relative", className)}>
      <Input
        role="combobox"
        aria-label={label}
        aria-expanded={visible}
        aria-controls={listId}
        aria-autocomplete="list"
        aria-activedescendant={visible && active >= 0 ? `${listId}-${active}` : undefined}
        // Password managers ignore autocomplete="off". Bitwarden always leaves
        // type="search" alone (data-bwignore only counts if the user opts in);
        // the others have their own opt-outs.
        type="search"
        autoComplete="off"
        data-bwignore="true"
        data-1p-ignore="true"
        data-lpignore="true"
        data-form-type="other"
        autoFocus={autoFocus}
        className="h-9 font-mono text-[13px] [&::-webkit-search-cancel-button]:appearance-none"
        value={value}
        placeholder={placeholder}
        onFocus={() => setOpen(true)}
        onBlur={() => {
          setOpen(false);
          setActive(-1);
        }}
        onChange={(e) => {
          onChange(e.target.value);
          setOpen(true);
          setActive(-1);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            if (shown.length === 0) return;
            e.preventDefault();
            setOpen(true);
            const down = e.key === "ArrowDown";
            // Nothing chosen yet: down goes to the first option, up to the last.
            if (active < 0) setActive(down ? 0 : shown.length - 1);
            else setActive((active + (down ? 1 : -1) + shown.length) % shown.length);
          } else if (e.key === "Enter" && visible && shown[active]) {
            e.preventDefault();
            pick(shown[active].key);
          } else if (e.key === "Escape") {
            e.preventDefault(); // list closed: the drawer closes, but a search input would clear itself first
          }
        }}
      />
      {visible && (
        <ul
          id={listId}
          role="listbox"
          aria-label={label}
          className="absolute left-0 z-30 mt-1 max-h-52 w-64 overflow-auto rounded-md border border-border bg-surface py-1 shadow-lg"
        >
          {shown.map((o, i) => (
            <li
              key={o.key}
              id={`${listId}-${i}`}
              role="option"
              aria-selected={i === active}
              // mousedown, not click: the input must not lose focus first.
              onMouseDown={(e) => {
                e.preventDefault();
                pick(o.key);
              }}
              className={cn(
                "flex cursor-pointer items-center justify-between gap-3 px-3 py-1.5 font-mono text-[13px] text-text-primary",
                i === active ? "bg-accent-soft" : "hover:bg-surface-alt",
              )}
            >
              <span className="truncate">{o.key}</span>
              <span className="text-[12px] text-text-muted">{o.count}</span>
            </li>
          ))}
          {isNew && (
            <li aria-hidden="true" className="px-3 py-1.5 text-[12px] text-text-muted">
              {t("users.field.new_attribute", "New attribute: {key}", { key: value.trim() })}
            </li>
          )}
        </ul>
      )}
    </div>
  );
}
