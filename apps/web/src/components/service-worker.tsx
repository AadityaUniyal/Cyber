"use client";

import { useEffect } from "react";

// Registers /sw.js in production builds only: in development it would cache hot-reload
// assets and get in the way.
export function ServiceWorker() {
  useEffect(() => {
    if (process.env.NODE_ENV !== "production" || !("serviceWorker" in navigator)) return;
    navigator.serviceWorker.register("/sw.js", { scope: "/", updateViaCache: "none" }).catch(() => {
      // Installing is optional; the dashboard works without it.
    });
  }, []);
  return null;
}
