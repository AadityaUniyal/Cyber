"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const NAV = [
  { href: "/", label: "Lookup", match: (p: string) => p === "/" || p.startsWith("/packages/") },
  { href: "/scans", label: "Scans", match: (p: string) => p.startsWith("/scans") },
  { href: "/alerts", label: "Alerts", match: (p: string) => p.startsWith("/alerts") },
  { href: "/rules", label: "Rules", match: (p: string) => p.startsWith("/rules") },
];

/** Main navigation; marks the current section with aria-current for screen readers. */
export function NavLinks() {
  return <Links pathname={usePathname()} />;
}

/** Same links without a current section: the prerendered shell, before the URL is known. */
export function NavLinksFallback() {
  return <Links pathname={null} />;
}

function Links({ pathname }: { pathname: string | null }) {
  return NAV.map((item) => {
    const current = pathname !== null && item.match(pathname);
    return (
      <Link
        key={item.href}
        href={item.href}
        aria-current={current ? "page" : undefined}
        className={`border-b-2 py-1 ${
          current
            ? "border-zinc-900 text-zinc-900 dark:border-zinc-100 dark:text-zinc-100"
            : "border-transparent hover:text-zinc-900 dark:hover:text-zinc-100"
        }`}
      >
        {item.label}
      </Link>
    );
  });
}
