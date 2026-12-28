"use client";

import { useEffect } from "react";

/** Streamed content arrives after the browser has tried to jump to the URL's #anchor;
 * render this next to that content to jump once it exists. */
export function ScrollToHash() {
  useEffect(() => {
    const id = decodeURIComponent(window.location.hash.slice(1));
    if (id) document.getElementById(id)?.scrollIntoView({ block: "start" });
  }, []);
  return null;
}
