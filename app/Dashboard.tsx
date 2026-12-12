"use client";

import dynamic from "next/dynamic";

const Daily = dynamic(() => import("../preview/daily/app.jsx"), {
  ssr: false,
  loading: ({ error }) => (
    <main className="wrap load">
      <h1>gcdRadar</h1>
      <p>{error ? "The daily briefing could not load." : "Preparing the daily security briefing…"}</p>
      <a href="/classic">Open the classic dashboard</a>
    </main>
  ),
});

export function Dashboard() {
  return <Daily />;
}
