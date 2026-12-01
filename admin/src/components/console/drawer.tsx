"use client";

import type * as React from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { createContext, useCallback, useContext, useMemo, useState, useTransition } from "react";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Lock } from "lucide-react";
import { usePendingReport } from "@/components/console/navigation-progress";
import { useStepUp } from "@/components/console/step-up";
import { Banner } from "@/components/ui/banner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogDescription, DialogTitle, SheetBody, SheetContent, SheetFooter } from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { TableRow } from "@/components/ui/table";
import { useT } from "@/i18n/client";
import { cn } from "@/lib/utils";

// Drawers are opened through the URL: ?new=1 or ?edit=<id>. The server
// renders the page with the item already loaded, Back closes the drawer, a
// link can point at it, and after a step-up the admin lands back in it.
//
// Waiting for the server before showing anything felt broken (seconds with
// no reaction to a click), so the drawer moves at once: it opens at the
// click with a skeleton inside, and is filled when the item arrives; it
// closes at the click, and the URL catches up. The "intent" below is what
// the admin asked for, valid until the URL confirms the navigation; after
// that, the server's props decide again.

type Intent = "open" | "close";

const DrawerNav = createContext<{
  intent: Intent | null;
  go: (href: string, intent: Intent) => void;
} | null>(null);

/** Put once around the console (layout): shares the drawer's intent with the page's drawer. */
export function DrawerNavProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const search = useSearchParams();
  const [intent, setIntent] = useState<Intent | null>(null);
  const [pending, startTransition] = useTransition();
  usePendingReport(pending);
  const go = useCallback(
    (href: string, next: Intent) => {
      setIntent(next);
      startTransition(() => router.push(href, { scroll: false }));
    },
    [router],
  );
  // Keep the optimistic state until the URL confirms the navigation. This
  // prevents stale server props from reopening a drawer during close.
  const drawerOpen = search.has("new") || search.has("edit");
  const confirmed = (intent === "open" && drawerOpen) || (intent === "close" && !drawerOpen);
  const value = useMemo(() => ({ intent: confirmed ? null : intent, go }), [confirmed, intent, go]);
  return <DrawerNav.Provider value={value}>{children}</DrawerNav.Provider>;
}

export function useDrawerUrl() {
  const router = useRouter();
  const nav = useContext(DrawerNav);
  const pathname = usePathname();
  const search = useSearchParams();
  const go = useCallback(
    (change: Record<string, string | null>) => {
      const p = new URLSearchParams(search.toString());
      for (const [k, v] of Object.entries(change)) {
        if (v === null) p.delete(k);
        else p.set(k, v);
      }
      const qs = p.toString();
      const href = pathname + (qs ? `?${qs}` : "");
      const intent: Intent = change.new || change.edit ? "open" : "close";
      if (nav) nav.go(href, intent);
      else router.push(href, { scroll: false });
    },
    [router, nav, pathname, search],
  );
  return {
    openNew: () => go({ new: "1", edit: null }),
    openEdit: (id: string) => go({ edit: id, new: null }),
    close: () => go({ new: null, edit: null }),
    /** close(), also dropping other URL parameters (those that pre-filled the form). */
    closeDropping: (keys: string[]) =>
      go({ new: null, edit: null, ...Object.fromEntries(keys.map((k) => [k, null] as const)) }),
  };
}

/**
 * A table row that opens its drawer when clicked anywhere (a phone has no room
 * to scroll to the "Edit" button). Clicks on buttons, links and fields keep
 * their own behavior.
 */
export function OpenRow({ id, className, ...props }: { id: string } & React.ComponentProps<"tr">) {
  const { openEdit } = useDrawerUrl();
  return (
    <TableRow
      className={cn("cursor-pointer", className)}
      onClick={(e) => {
        // A dialog opened from the row bubbles its clicks through the React tree.
        if (!e.currentTarget.contains(e.target as Node)) return;
        if ((e.target as HTMLElement).closest("button, a, input, label, [role=switch]")) return;
        openEdit(id);
      }}
      {...props}
    />
  );
}

/** Drawer frame: title, scrollable body, footer with Save / Cancel. */
export function Drawer({
  open,
  onClose,
  title,
  description,
  width,
  footer,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: React.ReactNode;
  width?: "md" | "lg";
  footer?: React.ReactNode;
  children: React.ReactNode;
}) {
  const { t } = useT();
  const intent = useContext(DrawerNav)?.intent ?? null;
  // Asked to open, the item is not here yet: skeleton.
  const waiting = intent === "open" && !open;
  const shown = intent === "close" ? false : open || intent === "open";

  // Escape, a click outside or the cross would drop what was typed: ask first.
  // The form is not known here, so "touched" is read from its events: typing
  // or choosing in a field, a checkbox, a switch, a chip. It starts again when
  // the drawer closes or its title changes (a created item opens as an edit).
  // shortcut: removing a row (a button) is not seen; add dirty tracking to the form if that matters.
  const [touched, setTouched] = useState(false);
  const [asking, setAsking] = useState(false);
  const [form, setForm] = useState(`${open}|${title}`);
  if (form !== `${open}|${title}`) {
    // https://react.dev/learn/you-might-not-need-an-effect#adjusting-some-state-when-a-prop-changes
    setForm(`${open}|${title}`);
    setTouched(false);
  }
  const touch = () => setTouched(true);
  return (
    <Dialog
      open={shown}
      onOpenChange={(o) => {
        if (o) return;
        if (touched) setAsking(true);
        else onClose();
      }}
    >
      <AlertDialog open={asking} onOpenChange={setAsking}>
        <AlertDialogContent>
          <AlertDialogTitle>{t("drawer.discard.title", "Discard your changes?")}</AlertDialogTitle>
          <AlertDialogDescription>
            {t("drawer.discard.description", "What you entered in this panel has not been saved and will be lost.")}
          </AlertDialogDescription>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("drawer.discard.keep", "Keep editing")}</AlertDialogCancel>
            <Button
              variant="destructive"
              onClick={() => {
                setAsking(false);
                setTouched(false);
                onClose();
              }}
            >
              {t("drawer.discard.confirm", "Discard")}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <SheetContent
        width={width}
        onInputCapture={touch}
        onClickCapture={(e) => {
          const control = "[role=checkbox], [role=switch], [aria-pressed], [role=option]";
          if ((e.target as HTMLElement).closest(control)) touch();
        }}
      >
        {waiting ? (
          <DrawerSkeleton />
        ) : (
          <>
            <SheetBody>
              <div>
                <DialogTitle>{title}</DialogTitle>
                <DialogDescription className={description ? undefined : "sr-only"}>
                  {description ?? title}
                </DialogDescription>
              </div>
              {children}
            </SheetBody>
            {footer && <SheetFooter>{footer}</SheetFooter>}
          </>
        )}
      </SheetContent>
    </Dialog>
  );
}

/** What a drawer looks like while its item loads: title, a few fields, the buttons. */
function DrawerSkeleton() {
  const { t } = useT();
  return (
    <>
      <SheetBody aria-busy="true">
        <div>
          <DialogTitle className="sr-only">{t("drawer.loading", "Loading…")}</DialogTitle>
          <DialogDescription className="sr-only">
            {t("drawer.loading_details", "The details are loading.")}
          </DialogDescription>
          <Skeleton className="h-6 w-56" />
          <Skeleton className="mt-2 h-4 w-72" />
        </div>
        {Array.from({ length: 5 }, (_, i) => (
          <div key={i} className="space-y-2">
            <Skeleton className="h-4 w-28" />
            <Skeleton className="h-9 w-full" />
          </div>
        ))}
      </SheetBody>
      <SheetFooter>
        <Skeleton className="h-9 w-24" />
        <Skeleton className="h-9 w-20" />
      </SheetFooter>
    </>
  );
}

/**
 * Why a form is read-only, if it is: no write permission, managed by a
 * configuration file, or no recent second factor (with the button to fix it).
 * Returns `locked` for the form's fields.
 */
export function useEditLock({
  canWrite,
  managedByConfig,
  intent,
}: {
  canWrite: boolean;
  managedByConfig?: boolean;
  intent?: string;
}) {
  const { t } = useT();
  const stepUp = useStepUp();
  let banner: React.ReactNode = null;
  if (!canWrite) {
    banner = <Banner tone="neutral">{t("edit_lock.read_only", "Read-only: your account may not change this.")}</Banner>;
  } else if (managedByConfig) {
    banner = (
      <Banner tone="neutral">
        {t(
          "edit_lock.managed",
          "Managed by a configuration file: change it there (configuration as code). Edits here are refused.",
        )}
      </Banner>
    );
  } else if (!stepUp.fresh) {
    banner = (
      <Banner tone="info">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span>
            {t("edit_lock.view_only", "View only. To make changes, confirm it's you with your second factor.")}
          </span>
          <Button size="xs" variant="secondary" onClick={() => stepUp.request("edit", intent)}>
            <Lock className="size-3.5" />
            {t("step_up.confirm", "Confirm it's you")}
          </Button>
        </div>
      </Banner>
    );
  }
  return { locked: !canWrite || !!managedByConfig || !stepUp.fresh, banner };
}
