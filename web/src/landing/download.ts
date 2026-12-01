const BASE = "https://github.com/brandongraff-dev/Paddock/releases/latest/download/";
export const RELEASES = "https://github.com/brandongraff-dev/Paddock/releases/latest";

export type Platform = "windows" | "mac-arm" | "mac-intel" | "linux-x64" | "linux-arm";

export interface Build {
  id: Platform;
  /** Short name used on the primary button: "Download for ___". */
  os: string;
  /** Quiet-link label. */
  label: string;
  asset: string;
}

export const BUILDS: Build[] = [
  { id: "windows", os: "Windows", label: "Windows installer", asset: "Paddock-Setup.exe" },
  { id: "mac-arm", os: "macOS", label: "macOS, Apple silicon", asset: "paddock_darwin_arm64.tar.gz" },
  { id: "mac-intel", os: "macOS", label: "macOS, Intel", asset: "paddock_darwin_amd64.tar.gz" },
  { id: "linux-x64", os: "Linux", label: "Linux, x86-64", asset: "paddock_linux_amd64.tar.gz" },
  { id: "linux-arm", os: "Linux", label: "Linux, arm64", asset: "paddock_linux_arm64.tar.gz" },
];
/** The portable Windows build, for people who do not want the installer. */
export const WINDOWS_ZIP: Build = { id: "windows", os: "Windows", label: "Windows .zip", asset: "paddock_windows_amd64.zip" };

export const urlFor = (b: Build) => BASE + b.asset;

export const ONE_LINERS = [
  { label: "macOS / Linux", cmd: "curl -fsSL https://openpaddock.dev/install.sh | sh" },
  { label: "Windows", cmd: "irm https://openpaddock.dev/install.ps1 | iex" },
] as const;

/** Best guess from the user agent alone (no network). null on phones and unknown systems. */
export function detect(): Platform | null {
  if (typeof navigator === "undefined") return null;
  const ua = navigator.userAgent || "";
  if (/android|iphone|ipad|ipod/i.test(ua)) return null;
  if (/windows/i.test(ua)) return "windows";
  if (/mac/i.test(ua)) return "mac-arm"; // most Macs sold since 2020; refined below where the browser says
  if (/linux|x11|cros/i.test(ua)) return /aarch64|arm/i.test(ua) ? "linux-arm" : "linux-x64";
  return null;
}

/** Chromium can report the CPU architecture locally; use it to tell Intel Macs and arm64 Linux apart. */
export async function refine(p: Platform): Promise<Platform> {
  const uad = (navigator as unknown as { userAgentData?: { getHighEntropyValues?: (k: string[]) => Promise<{ architecture?: string }> } }).userAgentData;
  if (!uad?.getHighEntropyValues) return p;
  try {
    const { architecture } = await uad.getHighEntropyValues(["architecture"]);
    if (p.startsWith("mac")) return architecture === "x86" ? "mac-intel" : "mac-arm";
    if (p.startsWith("linux")) return architecture === "arm" ? "linux-arm" : "linux-x64";
  } catch { /* keep the guess */ }
  return p;
}

/** Clipboard API where available, else a hidden textarea and execCommand. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* fall through to the textarea */ }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.cssText = "position:fixed;top:0;left:0;opacity:0;pointer-events:none";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}
