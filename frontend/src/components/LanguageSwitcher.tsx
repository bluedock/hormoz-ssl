import { useEffect, useState } from "react";
import { locale, setLocale, type Locale } from "../i18n";

const STORAGE_KEY = "hormoz.locale";

export default function LanguageSwitcher() {
  const [current, setCurrent] = useState<Locale>(locale());

  useEffect(() => {
    const stored = localStorage.getItem(STORAGE_KEY) as Locale | null;
    if (stored === "fa" || stored === "en") {
      setLocale(stored);
      setCurrent(stored);
    }
  }, []);

  const change = (next: Locale) => {
    setLocale(next);
    setCurrent(next);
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
