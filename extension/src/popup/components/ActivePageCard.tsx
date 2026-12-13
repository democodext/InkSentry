import { useEffect, useState } from "react";
import { AlertCircle, Globe, ShieldCheck } from "lucide-react";

interface ActivePageCardProps {
  title: string;
  url: string;
  hostDisplay: string;
  favIconUrl?: string | null;
  pageRestricted: boolean;
  isScanning: boolean;
  onScanPage: () => void;
}

function getSafeFaviconUrl(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
    return trimmed;
  }
  return null;
}

export function ActivePageCard({
  title,
  url,
  hostDisplay,
  favIconUrl,
  pageRestricted,
  isScanning,
  onScanPage,
}: ActivePageCardProps) {
  const safeFavicon = getSafeFaviconUrl(favIconUrl);
  const [faviconFailed, setFaviconFailed] = useState(false);

  useEffect(() => {
    setFaviconFailed(false);
  }, [safeFavicon, url]);

  return (
    <section className="card" aria-label="Current page">
      <div className="page-card-head">
        <span className="site-favicon-box" aria-hidden="true">
          {safeFavicon && !faviconFailed ? (
            <img
              className="site-favicon-img"
              src={safeFavicon}
              alt=""
              onError={() => setFaviconFailed(true)}
            />
          ) : (
            <Globe size={15} strokeWidth={1.8} />
          )}
        </span>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="page-title" title={title}>
            {title}
          </div>
          <div className="page-host" title={url || hostDisplay}>
            {hostDisplay}
          </div>
        </div>
      </div>

      {pageRestricted ? (
        <div className="notice-box" role="status">
          <AlertCircle size={15} strokeWidth={1.85} aria-hidden="true" style={{ flexShrink: 0, marginTop: 1 }} />
          <span>
            Browser system page — switch to a regular webpage or paste a link below to scan.
          </span>
        </div>
      ) : (
        <button
          type="button"
          className="btn-primary"
          disabled={isScanning || pageRestricted}
          onClick={onScanPage}
        >
          <ShieldCheck size={15} strokeWidth={2} aria-hidden="true" />
          <span>{isScanning ? "Scanning Page..." : "Scan This Page"}</span>
        </button>
      )}
    </section>
  );
}
