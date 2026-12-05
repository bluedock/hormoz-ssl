/**
 * Minimal internationalisation for the Hormoz SSL dashboard.
 *
 * The dashboard ships in English. Adding a language means adding a locale
 * object and calling `setLocale`; the RTL direction is applied to the
 * document element so the layout mirrors automatically.
 */

import { useSyncExternalStore } from "react";

export type Locale = "en" | "fa";

export const messages: Record<Locale, Record<string, string>> = {
  en: {
    "nav.dashboard": "Dashboard",
    "nav.certificates": "Certificates",
    "nav.domains": "Domains",
    "nav.acme": "ACME Accounts",
    "nav.directory": "Directory",
    "nav.audit": "Audit Log",
    "nav.users": "Users",
    "nav.settings": "Settings",
    "nav.ssh": "SSH Certificates",
    "nav.eab": "ACME Bindings",
    "nav.transparency": "Transparency Log",
    "nav.challenges": "DNS Challenges",
    "nav.signOut": "Sign out",
    "overview.active": "Active certificates",
    "overview.expiring": "Expiring soon",
    "overview.revoked": "Revoked",
    "overview.domains": "Domains",
    "overview.issue": "Issue certificate",
    "overview.recent": "Recent certificates",
    "overview.noCerts": "No certificates have been issued yet.",
    "cert.issue": "Issue a certificate",
    "cert.domains": "Domains (comma or space separated)",
    "cert.issueCta": "Issue via ACME (HTTP-01)",
    "cert.status": "Status",
    "cert.expires": "Expires",
    "cert.days": "Days",
    "cert.renew": "Renew",
    "cert.revoke": "Revoke",
    "cert.renewNow": "Renew now",
    "cert.chain": "Certificate chain (PEM)",
    "cert.sans": "Subject alternative names",
    "cert.details": "Details",
    "domain.add": "Register a domain",
    "domain.name": "Domain name",
    "domain.validation": "Validation method",
    "domain.register": "Register domain",
    "acme.register": "Register an ACME account",
    "acme.email": "Contact email",
    "acme.registerCta": "Register account",
    "audit.title": "Audit log",
    "audit.time": "Time",
    "audit.actor": "Actor",
    "audit.action": "Action",
    "audit.resource": "Resource",
    "users.create": "Create a user",
    "users.username": "Username",
    "users.email": "Email",
    "users.password": "Password (min. 12 characters)",
    "users.role": "Role",
    "users.createCta": "Create user",
    "users.keys": "API keys",
    "users.keyName": "Key name",
    "users.createKey": "Create API key",
    "settings.store": "Store a setting",
    "settings.key": "Key",
    "settings.value": "Value (JSON)",
    "settings.save": "Save setting",
    "settings.renewal": "Renewal engine",
    "settings.runRenewal": "Run renewal now",
    "login.username": "Username",
    "login.password": "Password",
    "login.signIn": "Sign in",
    "login.code": "One-time code",
    "login.verify": "Verify",
    "login.back": "Back",
    "login.failed": "the sign in failed",
    "ssh.issue": "Issue a certificate of the ssh",
    "ssh.principal": "Principal (the user the certificate is for)",
    "ssh.hours": "Validity in hours",
    "ssh.comment": "Comment",
    "ssh.issueCta": "Issue certificate",
    "ssh.caKey": "The certificate of the authority",
    "ssh.caKeyHint":
      "The machine that trusts the certificates puts this key into its known hosts.",
    "ssh.result": "The certificate that was issued",
    "ssh.certificate": "Certificate",
    "ssh.privateKey": "Private key of the user",
    "ssh.caCertificate": "Certificate of the authority",
    "ssh.empty": "No certificate of the ssh has been issued yet.",
    "eab.sub":
      "A binding links an account of the ACME protocol to a customer of the authority.",
    "eab.create": "Make a binding",
    "eab.name": "Name of the customer",
    "eab.createCta": "Make binding",
    "eab.issued": "The binding that was made",
    "eab.issuedHint":
      "The secret is shown once. Give it to the customer, who uses it with the ACME client.",
    "eab.secret": "Secret of the key",
    "eab.keys": "The bindings",
    "eab.provisioner": "Provisioner",
    "eab.created": "Made",
    "eab.state": "State",
    "eab.revoke": "Revoke",
    "eab.empty": "No binding has been made yet.",
    "transparency.sub":
      "Every certificate that the authority issues goes into this log, and the log is a chain of hashes.",
    "transparency.entries": "Entries",
    "transparency.entriesHint": "Certificates in the log",
    "transparency.head": "The hash of the last entry",
    "transparency.algorithm": "The algorithm of the hashes",
    "transparency.search": "Search the subject or the serial",
    "transparency.subject": "Subject",
    "transparency.serial": "Serial",
    "transparency.valid": "Validity",
    "transparency.hash": "Hash of the entry",
    "transparency.empty": "The log is empty.",
    "challenges.sub": "The records of the DNS that wait to be written",
    "challenges.domain": "Domain",
    "challenges.record": "The record to write",
    "challenges.value": "The value of the record",
    "challenges.status": "Status",
    "challenges.retry": "Try again",
    "challenges.empty": "No challenge of the dns is waiting.",
    "login.disclaimer":
      "Hormoz SSL is an independent private certificate authority. Certificates it issues are trusted only by systems that install the Hormoz SSL Root CA. It is not publicly trusted and does not act on behalf of any other CA.",
  },
  fa: {
    "nav.dashboard": "داشبورد",
    "nav.certificates": "گواهی‌ها",
    "nav.domains": "دامنه‌ها",
    "nav.acme": "حساب‌های ACME",
    "nav.directory": "دایرکتوری",
    "nav.audit": "گزارش ممیزی",
    "nav.users": "کاربران",
    "nav.settings": "تنظیمات",
    "nav.ssh": "گواهی‌های SSH",
    "nav.eab": "-bindingهای ACME",
    "nav.transparency": "گزارش شفافیت",
    "nav.challenges": "چالش‌های DNS",
    "nav.signOut": "خروج",
    "overview.active": "گواهی‌های فعال",
    "overview.expiring": "نزدیک به انقضا",
    "overview.revoked": "ابطال‌شده",
    "overview.domains": "دامنه‌ها",
    "overview.issue": "صدور گواهی",
    "overview.recent": "آخرین گواهی‌ها",
    "overview.noCerts": "هنوز گواهی‌ای صادر نشده است.",
    "cert.issue": "صدور گواهی",
    "cert.domains": "دامنه‌ها (با کاما یا فاصله جدا کنید)",
    "cert.issueCta": "صدور از طریق ACME (HTTP-01)",
    "cert.status": "وضعیت",
    "cert.expires": "انقضا",
    "cert.days": "روز",
    "cert.renew": "تمدید",
    "cert.revoke": "ابطال",
    "cert.renewNow": "تمدید فوری",
    "cert.chain": "زنجیره گواهی (PEM)",
    "cert.sans": "نام‌های جایگزین",
    "cert.details": "جزئیات",
    "domain.add": "ثبت دامنه",
    "domain.name": "نام دامنه",
    "domain.validation": "روش اعتبارسنجی",
    "domain.register": "ثبت دامنه",
    "acme.register": "ثبت حساب ACME",
    "acme.email": "ایمیل تماس",
    "acme.registerCta": "ثبت حساب",
    "audit.title": "گزارش ممیزی",
    "audit.time": "زمان",
    "audit.actor": "عامل",
    "audit.action": "عملیات",
    "audit.resource": "منبع",
    "users.create": "ایجاد کاربر",
    "users.username": "نام کاربری",
    "users.email": "ایمیل",
    "users.password": "گذرواژه (حداقل ۱۲ کاراکتر)",
    "users.role": "نقش",
    "users.createCta": "ایجاد کاربر",
    "users.keys": "کلیدهای API",
    "users.keyName": "نام کلید",
    "users.createKey": "ایجاد کلید API",
    "settings.store": "ذخیره تنظیم",
    "settings.key": "کلید",
    "settings.value": "مقدار (JSON)",
    "settings.save": "ذخیره",
    "settings.renewal": "موتور تمدید",
    "settings.runRenewal": "اجرای تمدید",
    "login.username": "نام کاربری",
    "login.password": "گذرواژه",
    "login.signIn": "ورود",
    "login.code": "کد یک‌بارمصرف",
    "login.verify": "تأیید",
    "login.back": "بازگشت",
    "login.failed": "ورود ناموفق بود",
    "ssh.issue": "صدور گواهی SSH",
    "ssh.principal": "کاربر (شخصی که گواهی برای او صادر می‌شود)",
    "ssh.hours": "اعتبار به ساعت",
    "ssh.comment": "توضیح",
    "ssh.issueCta": "صدور گواهی",
    "ssh.caKey": "گواهی مرجع صدور",
    "ssh.caKeyHint":
      "ماشینی که به گواهی‌ها اعتماد می‌کند، این کلید را در known hosts خود می‌گذارد.",
    "ssh.result": "گواهی صادرشده",
    "ssh.certificate": "گواهی",
    "ssh.privateKey": "کلید خصوصی کاربر",
    "ssh.caCertificate": "گواهی مرجع صدور",
    "ssh.empty": "هنوز گواهی SSH صادر نشده است.",
    "eab.sub": "پیوند یک حساب ACME به مشتری مرجع صدور.",
    "eab.create": "ساخت پیوند",
    "eab.name": "نام مشتری",
    "eab.createCta": "ساخت پیوند",
    "eab.issued": "پیوند ساخته‌شده",
    "eab.issuedHint":
      "رمز فقط یک‌بار نمایش داده می‌شود. آن را به مشتری بدهید تا با کلاینت ACME استفاده کند.",
    "eab.secret": "رمز کلید",
    "eab.keys": "پیوندها",
    "eab.provisioner": "پروویشنر",
    "eab.created": "زمان ساخت",
    "eab.state": "وضعیت",
    "eab.revoke": "ابطال",
    "eab.empty": "هنوز پیوندی ساخته نشده است.",
    "transparency.sub": "هر گواهی صادرشده در این گزارش ثبت می‌شود و گزارش زنجیره‌ای از هش‌ها است.",
    "transparency.entries": "ورودی‌ها",
    "transparency.entriesHint": "گواهی‌های ثبت‌شده",
    "transparency.head": "هش آخرین ورودی",
    "transparency.algorithm": "الگوریتم هش",
    "transparency.search": "جست‌وجوی نام یا شماره سریال",
    "transparency.subject": "موضوع",
    "transparency.serial": "شماره سریال",
    "transparency.valid": "اعتبار",
    "transparency.hash": "هش ورودی",
    "transparency.empty": "گزارش خالی است.",
    "challenges.sub": "رکوردهای DNS که منتظر نوشته شدن هستند",
    "challenges.domain": "دامنه",
    "challenges.record": "رکوردی که باید نوشته شود",
    "challenges.value": "مقدار رکورد",
    "challenges.status": "وضعیت",
    "challenges.retry": "تلاش دوباره",
    "challenges.empty": "هیچ چالش DNS در انتظار نیست.",
    "login.disclaimer":
      "هرموز SSL یک مرجع صدور گواهی خصوصی و مستقل است. گواهی‌های آن تنها در سامانه‌هایی معتبرند که گواهی ریشه هرمز SSL را نصب کرده باشند. این مرجع در سطح عمومی مورد اعتماد نیست و به نمایندگی هیچ مرجع دیگری نمی‌پردازد.",
  },
};

export const direction: Record<Locale, "ltr" | "rtl"> = {
  en: "ltr",
  fa: "rtl",
};

let current: Locale = "en";

const listeners = new Set<() => void>();

/** Translate a key. Unknown keys return the key itself. */
export function t(key: string): string {
  return messages[current][key] ?? key;
}

/** Switch the interface language and update the document direction. */
export function setLocale(locale: Locale) {
  current = locale;
  document.documentElement.lang = locale;
  document.documentElement.dir = direction[locale];
  for (const listener of listeners) listener();
}

/** The active locale. */
export function locale(): Locale {
  return current;
}

/** Subscribe to the changes of the locale. */
export function subscribeLocale(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/**
 * The active locale as a React value. A component that calls it is rendered
 * again when the operator switches the language.
 */
export function useLocale(): Locale {
  return useSyncExternalStore(subscribeLocale, locale, locale);
}
