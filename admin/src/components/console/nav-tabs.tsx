"use client";

import {
  AppWindow,
  Ban,
  Braces,
  KeyRound,
  ListChecks,
  Lock,
  Mail,
  Monitor,
  ScrollText,
  Settings2,
  ShieldCheck,
  Timer,
  User,
  Users,
  Webhook,
  type LucideIcon,
} from "lucide-react";
import { usePathname, useSearchParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { NavLink } from "@/components/console/nav-link";
import { usePendingTarget } from "@/components/console/navigation-progress";
import { Badge } from "@/components/ui/badge";
import { useT } from "@/i18n/client";
import { activeNav, hrefView, type NavIcon } from "@/lib/nav";
import { cn } from "@/lib/utils";

// The icons the rest of the console already uses for the same things (Ban:
// "Suspend…", Monitor: devices, KeyRound: keys, Settings2: "Manage realms").
const ICONS: Record<NavIcon, LucideIcon> = {
  clients: AppWindow,
  scopes: ListChecks,
  apis: Braces,
  sessions: Monitor,
  timeouts: Ban,
  users: User,
  roles: ShieldCheck,
  groups: Users,
  permissions: KeyRound,
  general: Settings2,
  security: Lock,
  sessionPolicy: Timer,
  email: Mail,
  auditPolicy: ScrollText,
  auditLog: ScrollText,
  webhooks: Webhook,
};

/** A section of lib/nav.ts, readable by this admin and translated (ConsoleLayout). */
export type NavTabsSection = {
  id: string;
  label: string;
  pages: { slug: string; tab?: string; href: string; label: string; icon?: NavIcon }[];
};

/** True once the header has scrolled away: the sentinel sits right under it. */
function useHeaderGone() {
  const sentinel = useRef<HTMLDivElement>(null);
  const [gone, setGone] = useState(false);
  useEffect(() => {
    if (!sentinel.current) return;
    const observer = new IntersectionObserver(([entry]) => setGone(!entry!.isIntersecting));
    observer.observe(sentinel.current);
    return () => observer.disconnect();
  }, []);
  return { sentinel, gone };
}

// The edge fades of a row of tabs that scrolls sideways.
const FADE = {
  right: "[mask-image:linear-gradient(to_right,#000_calc(100%-40px),transparent)]",
  left: "[mask-image:linear-gradient(to_left,#000_calc(100%-40px),transparent)]",
  both: "[mask-image:linear-gradient(to_right,transparent,#000_40px,#000_calc(100%-40px),transparent)]",
};

/**
 * A row of tabs wider than the window (a phone) scrolls sideways with no
 * scrollbar: an edge fades while more tabs hide behind it, and the active
 * tab is brought into view.
 */
function useTabRow(active: string | undefined) {
  const ref = useRef<HTMLDivElement>(null);
  const [fade, setFade] = useState("");
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.querySelector<HTMLElement>("[aria-current]")?.scrollIntoView({ block: "nearest", inline: "nearest" });
    const update = () => {
      const left = el.scrollLeft > 1;
      const right = el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
      let next = "";
      if (left && right) next = FADE.both;
      else if (left) next = FADE.left;
      else if (right) next = FADE.right;
      setFade(next);
    };
    const frame = requestAnimationFrame(update);
    el.addEventListener("scroll", update, { passive: true });
    window.addEventListener("resize", update);
    return () => {
      cancelAnimationFrame(frame);
      el.removeEventListener("scroll", update);
      window.removeEventListener("resize", update);
    };
  }, [active]);
  return [ref, fade] as const;
}

// The console's two menus. Primary tabs: 14px, 2px bottom border, accent when
// active. Under them, the pages of the active section: 13px with an icon, the
// active one in text-primary so that the two levels read apart. The second
// menu shows even with a single page (the admin may read only that one).
// Once the header is gone, its realm badge shows here: acting on the wrong
// realm is the costly mistake, so the realm stays in view.
export function NavTabs({
  sections,
  realm,
  realmSystem,
}: {
  sections: NavTabsSection[];
  realm: string;
  realmSystem?: boolean;
}) {
  const { t } = useT();
  const { sentinel, gone } = useHeaderGone();
  const pathSlug = usePathname().split("/")[3] ?? "";
  const pathTab = useSearchParams().get("tab");
  // The page being opened, as soon as it is clicked: the menus answer at once.
  const target = usePendingTarget();
  const next = target ? hrefView(target) : null;
  const { section, page } = next?.slug
    ? activeNav(sections, next.slug, next.tab)
    : activeNav(sections, pathSlug, pathTab);
  const subPages = section?.pages.filter((p) => p.icon) ?? [];
  const [mainRef, mainFade] = useTabRow(section?.id);
  const [subRef, subFade] = useTabRow(page ? `${page.slug}|${page.tab ?? ""}` : undefined);
  return (
    <>
      <div ref={sentinel} className="-mb-px h-px" aria-hidden />
      {/* Both menus stick to the top of the window as one block (the header
          scrolls away): no need to know the height of the first to place the second. */}
      <div className="sticky top-0 z-30 bg-surface">
        <nav aria-label={t("tabs.label", "Sections")} className="border-b border-border bg-surface">
          <div className="mx-auto flex max-w-[1360px] items-center gap-4 px-4 sm:px-6">
            <div
              ref={mainRef}
              className={cn("flex min-w-0 flex-1 gap-6 overflow-x-auto [scrollbar-width:none]", mainFade)}
            >
              {sections.map((s) => {
                const active = s.id === section?.id;
                return (
                  <NavLink
                    key={s.id}
                    href={s.pages[0]!.href}
                    aria-current={active ? "true" : undefined}
                    className={cn(
                      "-mb-px border-b-2 py-3.5 text-[14px] whitespace-nowrap transition-colors",
                      active
                        ? "border-accent font-semibold text-accent"
                        : "border-transparent font-medium text-text-secondary hover:text-text-primary",
                    )}
                  >
                    {s.label}
                  </NavLink>
                );
              })}
            </div>
            {gone && (
              <Badge tone={realmSystem ? "neutral" : "accent"} className="max-w-40 font-mono" title={realm}>
                <span className="truncate">{t("header.realm", "Realm: {realm}", { realm })}</span>
              </Badge>
            )}
          </div>
        </nav>
        {subPages.length > 0 && (
          <nav aria-label={t("tabs.sub_label", "Sub-sections")} className="border-b border-border bg-surface">
            <div
              ref={subRef}
              className={cn(
                "mx-auto flex max-w-[1360px] gap-7 overflow-x-auto px-4 [scrollbar-width:none] sm:px-6",
                subFade,
              )}
            >
              {subPages.map((p) => {
                const active = p === page;
                const Icon = ICONS[p.icon!];
                return (
                  <NavLink
                    key={p.href}
                    href={p.href}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "-mb-px inline-flex items-center gap-1.5 border-b-2 py-[11px] text-[13px] whitespace-nowrap transition-colors",
                      active
                        ? "border-text-primary font-semibold text-text-primary"
                        : "border-transparent font-medium text-text-secondary hover:text-text-primary",
                    )}
                  >
                    <Icon className="size-3.5 shrink-0" aria-hidden />
                    {p.label}
                  </NavLink>
                );
              })}
            </div>
          </nav>
        )}
      </div>
    </>
  );
}
