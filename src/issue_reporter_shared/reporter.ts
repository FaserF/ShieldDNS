/**
 * Centralized opt-in browser error reporter for FaserF web UIs.
 * Strictly inactive unless initialized with `{ enabled: true, endpoint }`.
 */

export interface ClientIssueReporterOptions {
  enabled: boolean;
  endpoint: string;
  appName?: string;
  maxPerSession?: number;
}

const TOKEN_RE = /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

export function redactClientText(input: string): string {
  return (input || '')
    .replace(TOKEN_RE, '[REDACTED_TOKEN]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(IPV4_RE, '[REDACTED_IP]');
}

let activeOptions: ClientIssueReporterOptions | null = null;
const seenKeys = new Set<string>();
let sentCount = 0;

export function reportClientError(
  errorType: string,
  message: string,
  stackTrace = '',
  context: Record<string, unknown> = {},
): void {
  if (!activeOptions || !activeOptions.enabled || !activeOptions.endpoint) return;
  const maxPerSession = activeOptions.maxPerSession ?? 5;
  if (sentCount >= maxPerSession) return;

  const cleanMsg = redactClientText(message).slice(0, 1200);
  const key = `${errorType}:${cleanMsg.slice(0, 160)}`;
  if (seenKeys.has(key)) return;
  seenKeys.add(key);
  sentCount += 1;

  const body = JSON.stringify({
    category: 'frontend',
    error_type: errorType,
    message: cleanMsg,
    stack_trace: redactClientText(stackTrace).slice(0, 3000),
    context: {
      ...context,
      app_name: activeOptions.appName ?? 'frontend',
      path: typeof window !== 'undefined' ? window.location.pathname : '',
    },
  });

  if (typeof fetch !== 'undefined') {
    void fetch(activeOptions.endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
    }).catch(() => undefined);
  }
}

export function initClientIssueReporter(options: ClientIssueReporterOptions): () => void {
  if (!options.enabled || typeof window === 'undefined') {
    activeOptions = null;
    return () => undefined;
  }
  activeOptions = options;
  const onError = (ev: ErrorEvent) => {
    reportClientError(ev.error?.name || 'Error', ev.message || 'Unhandled window error', ev.error?.stack || '');
  };
  const onRejection = (ev: PromiseRejectionEvent) => {
    const reason = ev.reason;
    const msg = reason instanceof Error ? reason.message : String(reason);
    const stack = reason instanceof Error ? reason.stack || '' : '';
    reportClientError('UnhandledRejection', msg, stack);
  };
  window.addEventListener('error', onError);
  window.addEventListener('unhandledrejection', onRejection);
  return () => {
    window.removeEventListener('error', onError);
    window.removeEventListener('unhandledrejection', onRejection);
    activeOptions = null;
  };
}
