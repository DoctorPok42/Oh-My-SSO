"use client";

import { usePathname } from "next/navigation";
import { NavLink } from "@/components/console/nav-link";
import { PageHeader } from "@/components/console/page-header";
import { buttonVariants } from "@/components/ui/button";
import { useT } from "@/i18n/client";
import { cn } from "@/lib/utils";

// A page that does not exist in a realm that does: shown inside the console,
// menus included, so the admin goes on from there. An unknown realm still
// gets the global not-found page (the layout calls notFound() itself).
export default function RealmNotFound() {
  const { t } = useT();
  const realm = usePathname().split("/")[2] ?? "";
  return (
    <>
      <PageHeader
        title={t("not_found.title", "Not found")}
        description={t("not_found.page_text", "This page does not exist in this realm.")}
      />
      <NavLink href={`/r/${realm}/dashboard`} className={cn(buttonVariants({ variant: "secondary", size: "sm" }))}>
        {t("not_found.dashboard", "Back to the dashboard")}
      </NavLink>
    </>
  );
}
