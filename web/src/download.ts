export const REPO = "https://github.com/brandongraff-dev/Paddock";
const REL = `${REPO}/releases/latest/download`;

export interface Target { id: string; label: string; file: string; url: string }

const T = (id: string, label: string, file: string): Target => ({ id, label, file, url: `${REL}/${file}` });

export const TARGETS: Target[] = [
  T("win", "Windows installer", "Paddock-Setup.exe"),
  T("win-zip", "Windows (zip)", "paddock_windows_amd64.zip"),
  T("mac-arm", "macOS, Apple silicon", "paddock_darwin_arm64.tar.gz"),
  T("mac-x64", "macOS, Intel", "paddock_darwin_amd64.tar.gz"),
  T("linux-x64", "Linux, x86-64", "paddock_linux_amd64.tar.gz"),
  T("linux-arm", "Linux, arm64", "paddock_linux_arm64.tar.gz"),
];

export const INSTALL_SH = "curl -fsSL https://openpaddock.dev/install.sh | sh";
export const INSTALL_PS = "irm https://openpaddock.dev/install.ps1 | iex";

/** Best guess at the visitor's platform. Returns null on phones and unknowns. */
export function detect(): Target | null {
  if (typeof navigator === "undefined") return null;
  const uaData = (navigator as unknown as { userAgentData?: { platform?: string } }).userAgentData;
  const ua = navigator.userAgent || "";
  const plat = `${uaData?.platform ?? ""} ${navigator.platform ?? ""} ${ua}`;
  if (/android|iphone|ipad|ipod|cros/i.test(plat)) return null;
  const find = (id: string) => TARGETS.find((t) => t.id === id) ?? null;
  if (/win/i.test(plat)) return find("win");
  // Browsers cannot tell Intel from Apple silicon, and the wrong build will not run.
  // Offer no guess: the page then lists both Mac builds, and install.sh checks the CPU itself.
  if (/mac/i.test(plat)) return null;
  if (/linux|x11/i.test(plat)) return /aarch64|arm64|armv8/i.test(plat) ? find("linux-arm") : find("linux-x64");
  return null;
}

/** Clipboard with a textarea fallback for insecure contexts and older browsers. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* fall through */ }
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
