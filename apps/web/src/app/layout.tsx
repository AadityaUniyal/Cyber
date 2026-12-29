import type { Metadata, Viewport } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import Link from "next/link";
import { Suspense } from "react";

import { ApiStatus, ApiStatusFallback } from "@/components/api-status";
import { ServiceWorker } from "@/components/service-worker";

import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "PackSentinel",
  description: "Catch malicious npm packages before they are installed.",
  applicationName: "PackSentinel",
  appleWebApp: { capable: true, title: "PackSentinel", statusBarStyle: "black-translucent" },
};

const NAV = [
  { href: "/", label: "Lookup" },
  { href: "/scans", label: "Scans" },
  { href: "/alerts", label: "Alerts" },
  { href: "/rules", label: "Rules" },
];

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#ffffff" },
    { media: "(prefers-color-scheme: dark)", color: "#0b0f14" },
  ],
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}>
      <body className="flex min-h-full flex-col font-sans">
        <ServiceWorker />
        <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-10 focus:rounded focus:bg-white focus:px-3 focus:py-2 focus:text-black">
          Skip to content
        </a>
        <header className="border-b border-zinc-200 dark:border-zinc-800">
          <div className="mx-auto flex max-w-5xl flex-wrap items-center gap-x-6 gap-y-3 px-4 py-4 sm:px-6">
            <Link href="/" className="flex items-center gap-2 font-semibold tracking-tight">
              {/* eslint-disable-next-line @next/next/no-img-element -- tiny static SVG */}
              <img src="/icon.svg" alt="" width={24} height={24} className="rounded-md" />
              PackSentinel
            </Link>
            <div className="ml-auto sm:order-last">
              <Suspense fallback={<ApiStatusFallback />}>
                <ApiStatus />
              </Suspense>
            </div>
            <nav aria-label="Main" className="order-last flex w-full gap-5 overflow-x-auto text-sm text-zinc-600 sm:order-none sm:w-auto dark:text-zinc-400">
              {NAV.map((item) => (
                <Link key={item.href} href={item.href} className="py-1 hover:text-zinc-900 dark:hover:text-zinc-100">
                  {item.label}
                </Link>
              ))}
            </nav>
          </div>
        </header>
        <main id="main" className="mx-auto w-full max-w-5xl flex-1 px-4 py-8 sm:px-6 sm:py-12">{children}</main>
      </body>
    </html>
  );
}
