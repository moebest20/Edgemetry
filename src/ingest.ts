import { partsForTs } from './time';
import { isBot, parseUa } from './ua';
import { computeVisitor } from './visitor';


/** Beacon bodies are tiny; anything larger is not one of ours. */
const MAX_BODY_BYTES = 4096;
@@ -68,17 +69,9 @@ function referrerHost(referrer: string, siteDomain: string): string {
  }
}

// 真实访客 IP：优先取 LightCDN 透传的客户端 IP，直连时回退 cf-connecting-ip
function realClientIp(request: Request): string {
  const cdnIp = request.headers.get('X-Real-IP');
  if (cdnIp && cdnIp.trim()) return cdnIp.trim();
  const xff = request.headers.get('x-forwarded-for');
  if (xff) {
    const first = xff.split(',')[0].trim();
    if (first) return first;
  }
  return request.headers.get('cf-connecting-ip') ?? '';
}

// 经 LightCDN 时，真实访客 IP 由 X-Real-IP 透传，连接来自 LightCDN 的“非 anycast”
// 边缘节点（即 Cloudflare 的亚太节点）。这些连接背后的访客均来自中国大陆，
@@ -114,16 +107,15 @@ const APAC_COLOS = new Set([
  'SYD', 'MEL', 'BNE', 'PER', 'ADL', 'AKL', 'WLG', 'CHC',
]);

function clientCountry(request: Request): string {
  const realIp = request.headers.get('X-Real-IP');
  if (realIp) {                       // 经 LightCDN（非 anycast，连接来自亚太节点）
    const colo = request.cf?.colo;
    if (colo && APAC_COLOS.has(colo)) return 'CN';
    // 极少数的非亚太 colo 才回退到 Cloudflare 国家字段
    const cc = request.cf?.country;
    if (cc) return cc;
  }
  return (request.cf?.country as string | undefined) ?? ''; // 直连：基于真实 IP，准确
}


@@ -202,7 +194,7 @@ async function readBounded(request: Request, limit: number): Promise<string | nu
  return new TextDecoder().decode(bytes);
}

export async function handleIngest(request: Request, env: Env): Promise<Response> {
  const declaredLength = Number(request.headers.get('content-length') ?? '0');
  if (declaredLength > MAX_BODY_BYTES) return beaconResponse(413, 'payload too large');

@@ -243,14 +235,14 @@ export async function handleIngest(request: Request, env: Env): Promise<Response

  const now = Math.floor(Date.now() / 1000);
  const parts = partsForTs(now);
  const ip = realClientIp(request);
  const visitor = await computeVisitor(env.DB, parts, site.id, ip, userAgent);

  const { browser, os, device } = parseUa(userAgent);
  const name = typeof payload.n === 'string' && payload.n !== '' ? clamp(payload.n, 64) : 'pageview';
  const referrer = typeof payload.r === 'string' ? payload.r : '';
  const params = target.searchParams;
  const country = await clientCountry(request, ip);

  await insertEvent(env.DB, rawTable(parts.suffix), [
    site.id,
