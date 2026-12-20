import { redis } from "./redis";

export async function rateLimiter(context: any): Promise<any> {
  const pathname = new URL(context.request.url).pathname;
  if (
    pathname === "/metrics" ||
    pathname.startsWith("/health/") ||
    pathname.startsWith("/.well-known/")
  ) {
    return;
  }

  const ip = getClientIp(context);
  const globalLimit = positiveInt(process.env.RATE_LIMIT_REQUESTS_PER_MINUTE, 120);
  const globalResult = await hitBucket(`rate:global:${ip}`, 60, globalLimit);
  if (globalResult === "unavailable") {
    context.set.status = 503;
    return { error: "rate_limit_unavailable" };
  }
  if (globalResult === "exceeded") {
    context.set.status = 429;
    context.set.headers["retry-after"] = "60";
    return { error: "rate_limit_exceeded" };
  }

  if (context.request.method === "POST" && pathname === "/auth/approvals/start") {
    const approvalLimit = positiveInt(process.env.APPROVAL_START_RATE_LIMIT, 10);
    const approvalWindow = positiveInt(process.env.APPROVAL_START_RATE_WINDOW_SECONDS, 600);
    const approvalResult = await hitBucket(
      `rate:approval-start:${ip}`,
      approvalWindow,
      approvalLimit,
    );
    if (approvalResult === "unavailable") {
      context.set.status = 503;
      return { error: "rate_limit_unavailable" };
    }
    if (approvalResult === "exceeded") {
      context.set.status = 429;
      context.set.headers["retry-after"] = String(approvalWindow);
      return { error: "rate_limit_exceeded" };
    }
  }
}

async function hitBucket(
  key: string,
  windowSeconds: number,
  limit: number,
): Promise<"ok" | "exceeded" | "unavailable"> {
  try {
    const count = await redis.incr(key);
    if (count === 1) await redis.expire(key, windowSeconds);
    return count > limit ? "exceeded" : "ok";
  } catch {
    return "unavailable";
  }
}

function positiveInt(raw: string | undefined, fallback: number): number {
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export function getClientIp(context: any): string {
  const headers = context.request.headers;
  if (process.env.TRUST_PROXY_HEADERS === "true") {
    if (process.env.TRUST_CLOUDFLARE_HEADERS === "true") {
      const cloudflare = headers.get("cf-connecting-ip")?.trim();
      if (cloudflare) return cloudflare;
    }
    const real = headers.get("x-real-ip")?.trim();
    if (real) return real;
    const forwarded = headers.get("x-forwarded-for");
    const firstForwarded = forwarded?.split(",")[0]?.trim();
    if (firstForwarded) return firstForwarded;
  }

  if (context.server?.requestIP) {
    const info = context.server.requestIP(context.request);
    if (info?.address) return info.address;
  }
  return "unknown";
}
