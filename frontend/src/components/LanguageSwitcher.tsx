import { useEffect } from "react";
import { setLocale, useLocale, type Locale } from "../i18n";

const STORAGE_KEY = "hormoz.locale";

export default function LanguageSwitcher() {
  const current = useLocale();

  useEffect(() => {
    const stored = localStorage.getItem(STORAGE_KEY) as Locale | null;
    if (stored === "fa" || stored === "en") {
      setLocale(stored);
    }
  }, []);

  const change = (next: Locale) => {
    setLocale(next);
    localStorage.setItem(STORAGE_KEY, next);
  };

  return (
    <div className="lang-switch" role="group" aria-label="Language">
      <button
        className={`lang-btn${current === "en" ? " active" : ""}`}
        onClick={() => change("en")}
        type="button"
      >
        EN
      </button>
      <button
        className={`lang-btn${current === "fa" ? " active" : ""}`}
        onClick={() => change("fa")}
        type="button"
      >
        فارسی
      </button>
    </div>
  );
}
