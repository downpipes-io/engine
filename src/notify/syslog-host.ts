// syslog-host.ts -- the shape rule for a syslog sink host, shared by the config boundaries (admin/router-push.ts,
// sched/scheduler-do-siem-push.ts), the egress allowlist match (notify/push-egress.ts) and the sender
// (notify/siem-syslog-sender.ts).

// isPlainSyslogHost reports whether a syslog sink host is a plain hostname or an IP literal and nothing else:
// dot-separated letters, digits and hyphens (one DNS label shape each), or a bracketed IPv6 literal. The port
// is its own field, so a ':' outside the IPv6 brackets, and any '#', '/', '?', '@', '%' or whitespace, makes the
// string more than a host. Such a string reads as one name to a suffix match on the raw text and as another to
// the URL parser and to connect(), so it is refused wherever a syslog host is stored, matched or dialled. An
// address the URL parser cannot read is refused too.
export function isPlainSyslogHost(host: string): boolean {
  if (host.length === 0 || host.length > 255) return false;
  if (host.startsWith("[")) {
    if (!/^\[[0-9a-fA-F:.]+\]$/.test(host) || !host.includes(":")) return false;
  } else if (!host.split(".").every((l) => /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(l))) {
    return false;
  }
  return URL.canParse(`https://${host}`);
}
