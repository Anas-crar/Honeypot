"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const NAV_ITEMS = [
  { href: "/", code: "01", label: "Overview" },
  { href: "/live-feed", code: "02", label: "Live Feed" },
  { href: "/investigate", code: "03", label: "Investigate" },
  { href: "/adaptive-defence", code: "04", label: "Adaptive Defence" },
  { href: "/honeypots", code: "05", label: "Honeypots" },
  { href: "/settings", code: "06", label: "Settings" },
];

export function SidebarNav() {
  const pathname = usePathname();
  return (
    <nav>
      {NAV_ITEMS.map((item) => {
        const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
        return (
          <Link key={item.href} href={item.href} className={active ? "active" : ""}>
            <span>{item.code}</span>
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
