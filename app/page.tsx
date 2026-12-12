import { readFileSync } from "node:fs";
import { SITE } from "@/lib/site";
import { Dashboard } from "./Dashboard";

export const metadata = {
  title: { absolute: `${SITE.name} — ${SITE.tagline}` },
  description: SITE.description,
};

// Keep the standalone dashboard's reset on this route only.
const css = ["style", "radar", "front", "breaches"]
  .map(name => readFileSync(`preview/daily/${name}.css`, "utf8"))
  .join("\n")
  .replaceAll("--font-plex-mono:Plex;", "")
  .replaceAll("Plex,", "var(--font-plex-mono),")
  .replaceAll("Inter,", "var(--font-inter),");

export default function Home() {
  return <>
    <style>{css}</style>
    <Dashboard />
  </>;
}
