/**
 * WhatsApp AI Booking Concierge Worker - v4.9.0 (Local RFC3339 Calendar Sync, Deterministic Requested-Hour Fidelity & Full-Day Slot Clarity)
 *
 * Architectural & Security Hardening Summary:
 * 1. Unified Non-Hydrogen Google Gemini Engine: Routes text, multimodal vehicle photo inspection,
 *    native WhatsApp voice-note transcription (ASR), and function calling through `gemini-3.8-flash`
 *    primary -> `gemini-3.5-flash-lite` -> `gemini-2.5-flash` with `thinkingLevel: "LOW"`,
 *    role-alternating history normalization, mid-turn `thoughtSignature` sanitization, and a
 *    dedicated tool-free final synthesis step.
 * 2. Serialized Per-Customer Turn Lease & Multi-Contact Attribution: Isolates `__TURN_LOCK__` rows
 *    from burst message drains, attributes `value.contacts` per sender (`wa_id` / `from_user_id`),
 *    handles WhatsApp `location` pins cleanly, ignores emoji `reaction` events, and wraps turn
 *    execution in guaranteed outage fallback recovery.
 * 3. Collision-Safe Scheduling & Booking Lifecycle Integrity: Enforces operating hours, closed-day
 *    blocks, past-timestamp rejection, duration-aware closing-time buffers, and cross-customer
 *    Supabase + Google Calendar `freeBusy` interval overlap checks across `create_booking`,
 *    `reschedule_booking`, and `modify_booking_service`, plus two-step cancellation confirmation
 *    and multi-booking disambiguation.
 * 4. Defense-in-Depth Security & Privacy Hygiene: Enforces webhook payload size limits, HMAC-SHA256
 *    verification, Meta CDN SSRF allowlisting before forwarding bearer tokens, PostgREST filter
 *    sanitization (`pgEq`), strict `(tenant_id, customer_id)` scoping on all mutations, and PII/secret
 *    redaction in structured logs.
 */

export interface Env {
  WHATSAPP_VERIFY_TOKEN: string;
  WHATSAPP_ACCESS_TOKEN: string;
  WHATSAPP_PHONE_NUMBER_ID: string;
  META_APP_SECRET: string;
  SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY: string;
  GRAPH_API_BASE_URL?: string;
  GEMINI_API_KEY: string;
  GEMINI_MODEL?: string;
  GEMINI_FALLBACK_MODEL?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GOOGLE_REFRESH_TOKEN?: string;
  GOOGLE_CALENDAR_ID?: string;
}

type Obj = Record<string, unknown>;
type Language =
  | 'Malaysian English'
  | 'Malaysian Bahasa Melayu'
  | 'Simplified Chinese'
  | 'Traditional Chinese'
  | 'Tamil';

interface ChatTurn {
  role: 'user' | 'model';
  text: string;
  menu_service_ids?: string[];
}

interface Tenant {
  id: string;
  business_name: string;
  demo_code: string | null;
  whatsapp_phone_id: string | null;
  deposit_link: string | null;
  operating_hours: Record<string, string> | null;
  tone_rules: string | null;
  timezone: string | null;
  google_refresh_token: string | null;
  google_calendar_id: string | null;
  address?: string | null;
  google_maps_url?: string | null;
  amenities?: string | string[] | null;
  payment_methods?: string | string[] | null;
  warranty_policy?: string | null;
  pickup_delivery_policy?: string | null;
  faq_notes?: string | null;
}

interface Service {
  id: string;
  tenant_id: string;
  name: string;
  vehicle_tier: string;
  base_price: number;
  currency: string;
  duration_mins: number;
  description: string | null;
  is_active?: boolean;
}

interface Conversation {
  id: string;
  customer_id: string;
  tenant_id: string;
  history_json: ChatTurn[];
  lead_status: 'new' | 'quoted' | 'booking_pending' | 'booked' | 'escalated';
  ai_paused_until: string | null;
  last_message_at?: string | null;
}

interface CustomerProfile {
  id: string;
  tenant_id: string;
  customer_id: string;
  phone_number: string | null;
  bsuid: string | null;
  full_name: string | null;
  visit_count: number;
  vehicles: Array<{ model: string; tier?: string }>;
  last_service_name: string | null;
  last_service_at: string | null;
  preferences: string | null;
  studio_notes: string | null;
}

interface BookingRow {
  id: string;
  tenant_id: string;
  customer_id: string;
  customer_name: string;
  customer_phone?: string | null;
  vehicle_model: string;
  service_id?: string | null;
  service_name: string;
  slot_start: string;
  slot_end: string;
  quoted_amount: number;
  deposit_paid: boolean;
  google_event_id: string | null;
}

interface InboundContact {
  phoneNumber: string | null;
  bsuid: string | null;
  profileName: string | null;
}

interface ImageInput {
  base64: string;
  mimeType: string;
}

interface RuntimeTurnState {
  quoted: boolean;
  booked: boolean;
  escalated: boolean;
  bookingSummary: BookingSummaryCard | null;
  menuServiceIds: string[];
  audioText: string | null;
}

interface BookingSummaryCard {
  bookingId: string;
  customerName: string;
  customerPhone: string;
  vehicleModel: string;
  serviceName: string;
  slotStartLocal: string;
  quotedAmount: number;
  currency: string;
  depositLink: string | null;
  depositPaid: boolean;
}

interface ConciergeParams {
  tenant: Tenant;
  conversation: Conversation;
  customerProfile: CustomerProfile | null;
  activeBookings: BookingRow[];
  services: Service[];
  history: ChatTurn[];
  userText: string;
  latestText: string;
  images: ImageInput[];
  photoSent: boolean;
  language: Language;
  isFirstOpening: boolean;
  isBareDemoOrReset: boolean;
  inboundPhone: string | null;
  env: Env;
  state: RuntimeTurnState;
}

const BUILD_ID = 'concierge-v4.9.0-calendar-tz-slot-fidelity';
const DEFAULT_GEMINI_MODEL = 'gemini-3.5-flash-lite';
const SECONDARY_GEMINI_MODEL = 'gemini-3.8-flash';
const LEGACY_GEMINI_MODEL = 'gemini-2.5-flash';
const MAX_WEBHOOK_BYTES = 512 * 1024;
const WORKER_DEADLINE_BUDGET_MS = 23_500;
const GEMINI_STOP_BUDGET_MS = 20_500;
const DEBOUNCE_MS = 1600;
const TURN_LOCK_TEXT = '__TURN_LOCK__';
const TURN_LOCK_TTL_MS = 15_000;
const PAUSE_MS = 4 * 60 * 60 * 1000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RESET_RE = /^\/?reset$/i;
const DEMO_RE = /^demo\s+([a-z0-9_-]{1,80})(?:\s+([\s\S]*))?$/i;

const TRADITIONAL_CJK_RE =
  /[體華語請謝謝預約車幫後兩點嗎們裡開號問讓這個還沒對說話電時間錢麼給過會能種樣關係邊裏發談價格訂確認幾門服務保養洗車打蠟貼膜鍍膜老闆電話號碼地址哪裡怎麼什麼為什麼]/u;

const GENERIC_NAME_BLOCKLIST = new Set([
  'boss',
  'bos',
  'customer',
  'client',
  'guest',
  'user',
  'unknown',
  'admin',
  'owner',
  'bro',
  'sis',
  'sir',
  'madam',
  'test',
  'na',
  'n/a',
  'none',
  'ok',
  'okay',
  'yes',
  'yeah',
  'yep',
  'yup',
  'no',
  'nah',
  'ya',
  'ye',
  'hi',
  'hello',
  'helo',
  'hey',
  'tq',
  'thanks',
  'thank',
  'pls',
  'plz',
  'please',
  'bm',
  'en',
  'sedan',
  'suv',
  'mpv',
  'coupe',
  'pickup',
  'booking',
  'slot',
  '-',
  '.',
]);

const SHORT_CONTINUATION_TOKENS = new Set([
  'ok',
  'okay',
  'k',
  'kk',
  'yes',
  'yeah',
  'yep',
  'yup',
  'no',
  'nah',
  'hi',
  'hello',
  'helo',
  'bro',
  'boss',
  'bos',
  'tq',
  'thanks',
  'tomorrow',
  'today',
  'morning',
  'afternoon',
  'evening',
  'night',
  'monday',
  'tuesday',
  'wednesday',
  'thursday',
  'friday',
  'saturday',
  'sunday',
  'esok',
  'harini',
  'lusa',
  'pagi',
  'petang',
  'malam',
  'isnin',
  'selasa',
  'rabu',
  'khamis',
  'jumaat',
  'sabtu',
  'ahad',
  'sedan',
  'suv',
  'mpv',
  'coupe',
  'pickup',
  '4x4',
]);

const BM_CORE_WORDS = new Set([
  'saya', 'sy', 'sye', 'aku', 'awak', 'kamu', 'kita', 'korang', 'encik', 'cik', 'puan',
  'nak', 'nk', 'hendak', 'mahu', 'buat', 'tukar', 'minyak', 'boleh', 'blh', 'bleh',
  'berapa', 'berape', 'brp', 'brape', 'harge', 'harga', 'kereta', 'kete', 'keta', 'kenderaan',
  'pukul', 'pkl', 'pagi', 'pg', 'petang', 'ptg', 'malam', 'mlm', 'tengahari', 'tgh',
  'esok', 'harini', 'hari', 'lusa', 'semalam', 'minggu', 'bulan',
  'isnin', 'selasa', 'rabu', 'khamis', 'jumaat', 'sabtu', 'ahad',
  'kat', 'kt', 'mana', 'mane', 'lokasi', 'alamat', 'jalan', 'jln', 'simpang', 'sebelah', 'depan',
  'bukak', 'buka', 'tutup', 'cuci', 'basuh', 'kilat', 'servis', 'pakej', 'tempah', 'tempahan',
  'tolong', 'tlg', 'sambung', 'kedai', 'bengkel', 'tanya', 'semak', 'kosong', 'penuh',
  'tak', 'tk', 'xde', 'tiada', 'ade', 'ada', 'apa', 'ape', 'apakah', 'kenapa', 'knp', 'bila', 'bile',
  'camne', 'macam', 'mcm', 'dlm', 'dalam', 'utk', 'untuk', 'dgn', 'dengan', 'yg', 'yang', 'yamg',
  'je', 'jer', 'saje', 'saja', 'tau', 'tahu', 'ke', 'kah', 'pun', 'pon', 'lagi', 'lg',
  'sekali', 'nombor', 'satu', 'dua', 'tiga', 'empat', 'lima',
  'lepas', 'sebelum', 'selepas', 'memang', 'mmg', 'dpt', 'dapat', 'bagi', 'bg',
  'hantar', 'dtg', 'datang', 'pergi', 'pgi', 'ambik', 'ambil', 'siap', 'lama',
  'terima', 'kasih', 'tqvm', 'salam', 'assalamualaikum', 'maaf', 'sori',
  'batal', 'cancelkan', 'tukarkan', 'ubah', 'sahkan', 'bayar', 'resit', 'baki', 'depositnya',
  'tauke', 'taukeh', 'pengurus', 'kemalangan', 'eksiden', 'insurans', 'aduan', 'komplen',
]);

// Shared Malaysian automotive loanwords commonly embedded inside Bahasa Melayu / Manglish sentences
const SHARED_AUTO_LOANWORDS = new Set([
  'book', 'booking', 'slot', 'slots', 'polish', 'tint', 'tinted', 'tinting', 'coating',
  'wash', 'ppf', 'wax', 'cancel', 'reschedule', 'update', 'confirm', 'confirmed',
  'studio', 'shop', 'owner', 'price', 'package', 'packages', 'promo', 'deposit', 'boss', 'bos',
]);

const EN_CORE_WORDS = new Set([
  'i', 'im', "i'm", 'ive', "i've", 'my', 'me', 'we', 'our', 'you', 'your', 'yours',
  'the', 'a', 'an', 'this', 'that', 'these', 'those', 'it', 'its', "it's",
  'is', 'are', 'was', 'were', 'am', 'be', 'been', 'being',
  'do', 'does', 'did', "don't", 'dont', 'can', 'could', 'would', 'will', 'shall', 'should', 'may', 'might',
  'have', 'has', 'had', 'got', 'get', 'getting', 'want', 'wanna', 'need', 'looking', 'check', 'checking',
  'reserve', 'change', 'how', 'much', 'what', 'whats', "what's", 'where', 'when', 'which', 'who', 'why',
  'prices', 'pricing', 'cost', 'quote', 'quotation', 'service', 'services',
  'available', 'availability', 'time', 'date', 'today', 'tomorrow', 'morning', 'afternoon', 'evening',
  'location', 'address', 'directions', 'hours', 'open', 'close', 'closed',
  'car', 'vehicle', 'sedan', 'suv', 'mpv', 'coupe', 'pickup', 'paint',
  'please', 'pls', 'plz', 'thanks', 'thank', 'hello', 'hi', 'hey', 'speak', 'talk', 'manager', 'staff',
  'name', 'phone', 'number', 'contact', 'details', 'for', 'with', 'from', 'at', 'on', 'in', 'to', 'of', 'and', 'or', 'if', 'about',
]);

const SYSTEM_COPY: Record<Language, { audioRetry: string; transientOutage: string }> = {
  'Malaysian English': {
    audioRetry:
      "Sorry boss, I couldn't catch your voice note clearly just now. Could you type your message or send the voice note again so I can help with packages or slots?",
    transientOutage:
      'Sorry boss, our system hit a quick connection hiccup just now. Please resend your message in a moment and I will assist you right away!',
  },
  'Malaysian Bahasa Melayu': {
    audioRetry:
      'Maaf boss, saya tak dapat tangkap voice note boss dengan jelas tadi. Boleh taip mesej atau hantar semula voice note supaya saya boleh bantu semak pakej atau slot?',
    transientOutage:
      'Maaf boss, sambungan sistem kami terganggu sekejap tadi. Boleh hantar semula mesej boss sebentar lagi supaya saya dapat bantu terus?',
  },
  'Simplified Chinese': {
    audioRetry:
      '抱歉老板，刚才没能听清您的语音消息。麻烦您打字发送，或重新发送一次语音，我马上为您查询配套与预约时段！',
    transientOutage:
      '抱歉老板，系统刚才出现短暂连接波动，请稍后再发送一次消息，我马上为您处理！',
  },
  'Traditional Chinese': {
    audioRetry:
      '抱歉老闆，剛才沒能聽清您的語音訊息。麻煩您打字發送，或重新發送一次語音，我馬上為您查詢配套與預約時段！',
    transientOutage:
      '抱歉老闆，系統剛才出現短暫連線波動，請稍後再發送一次訊息，我馬上為您處理！',
  },
  Tamil: {
    audioRetry:
      'மன்னிக்கவும் பாஸ், உங்கள் குரல் பதிவை தெளிவாகக் கேட்க முடியவில்லை. தயவுசெய்து செய்தியைத் தட்டச்சு செய்யவும் அல்லது மீண்டும் குரல் பதிவை அனுப்பவும்.',
    transientOutage:
      'மன்னிக்கவும் பாஸ், கணினியில் சிறிய இணைப்புத் தடை ஏற்பட்டுள்ளது. தயவுசெய்து சற்று நேரத்தில் உங்கள் செய்தியை மீண்டும் அனுப்பவும்.',
  },
};

// Per-model short circuit-breaker (`modelName` -> epoch ms)
const modelCooldown = new Map<string, number>();

function isModelCoolingDown(modelName: string): boolean {
  const until = modelCooldown.get(modelName) ?? 0;
  if (until <= Date.now()) {
    if (until > 0) modelCooldown.delete(modelName);
    return false;
  }
  return true;
}

function setModelCooldown(modelName: string, durationMs = 20_000): void {
  modelCooldown.set(modelName, Date.now() + durationMs);
}

const obj = (x: unknown): Obj | null =>
  x !== null && typeof x === 'object' && !Array.isArray(x) ? (x as Obj) : null;
const str = (x: unknown): string => (typeof x === 'string' ? x : '');
const arr = (x: unknown): unknown[] => (Array.isArray(x) ? x : []);
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function remainingBudgetMs(deadlineMs: number, reserveMs = 1500): number {
  return Math.max(0, deadlineMs - Date.now() - reserveMs);
}

function boundedTimeoutSignal(desiredMs: number, deadlineMs: number, reserveMs = 1500): AbortSignal {
  const rem = remainingBudgetMs(deadlineMs, reserveMs);
  const effectiveMs = Math.max(800, Math.min(desiredMs, rem));
  return AbortSignal.timeout(effectiveMs);
}

function uuid(x: unknown): string {
  if (typeof x !== 'string' || !UUID_RE.test(x)) throw new Error('invalid_uuid');
  return x;
}

/**
 * Safely encode a value for PostgREST `eq.<val>` URL filters.
 * Wraps values containing PostgREST reserved syntax characters in double quotes with escaping.
 */
function pgEq(raw: unknown): string {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  if (/[,()"'\\]/.test(s)) {
    const escaped = s.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    return encodeURIComponent(`"${escaped}"`);
  }
  return encodeURIComponent(s);
}

function maskPii(raw: unknown): string {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  if (s.length <= 6) return '***';
  return `${s.slice(0, 3)}***${s.slice(-3)}`;
}

function redactSecrets(raw: string, env?: Partial<Env>): string {
  let out = String(raw ?? '')
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_GEMINI_KEY]')
    .replace(/EAA[0-9A-Za-z]{20,}/g, '[REDACTED_META_TOKEN]')
    .replace(/eyJ[0-9A-Za-z._-]{20,}/g, '[REDACTED_JWT]');
  if (env?.GEMINI_API_KEY) out = out.split(env.GEMINI_API_KEY).join('[REDACTED_GEMINI_KEY]');
  if (env?.WHATSAPP_ACCESS_TOKEN) {
    out = out.split(env.WHATSAPP_ACCESS_TOKEN).join('[REDACTED_META_TOKEN]');
  }
  if (env?.SUPABASE_SERVICE_ROLE_KEY) {
    out = out.split(env.SUPABASE_SERVICE_ROLE_KEY).join('[REDACTED_SB_KEY]');
  }
  return out;
}

function log(
  level: 'info' | 'warn' | 'error',
  event: string,
  meta: Record<string, unknown> = {}
): void {
  const payload = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    build: BUILD_ID,
    event,
    ...meta,
  });
  if (level === 'error') console.error(payload);
  else if (level === 'warn') console.warn(payload);
  else console.log(payload);
}

// ============================================================================
// 1. CLOUDFLARE WORKER ENTRYPOINT & META SIGNATURE VERIFICATION
// ============================================================================

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/health') {
      return new Response(
        JSON.stringify({
          ok: true,
          build: BUILD_ID,
          engine: 'gemini-unified',
          primary_model: String(env.GEMINI_MODEL ?? '').trim() || DEFAULT_GEMINI_MODEL,
          model_chain: getGeminiModelCandidates(env),
          gemini_configured: Boolean(String(env.GEMINI_API_KEY ?? '').trim()),
          google_oauth_configured: Boolean(
            String(env.GOOGLE_CLIENT_ID ?? '').trim() &&
              String(env.GOOGLE_CLIENT_SECRET ?? '').trim()
          ),
        }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'X-Concierge-Build': BUILD_ID },
        }
      );
    }

    if (url.pathname !== '/webhook') {
      return new Response('Not Found', { status: 404 });
    }

    if (request.method === 'GET') {
      const mode = url.searchParams.get('hub.mode');
      const token = url.searchParams.get('hub.verify_token');
      const challenge = url.searchParams.get('hub.challenge');
      if (mode === 'subscribe' && token === env.WHATSAPP_VERIFY_TOKEN && challenge) {
        return new Response(challenge, {
          status: 200,
          headers: { 'Content-Type': 'text/plain', 'X-Concierge-Build': BUILD_ID },
        });
      }
      return new Response('Forbidden', { status: 403 });
    }

    if (request.method === 'POST') {
      const contentLenHeader = Number(request.headers.get('Content-Length') || '0');
      if (Number.isFinite(contentLenHeader) && contentLenHeader > MAX_WEBHOOK_BYTES) {
        return new Response('Payload Too Large', { status: 413 });
      }

      const rawBody = await request.arrayBuffer();
      if (rawBody.byteLength > MAX_WEBHOOK_BYTES) {
        return new Response('Payload Too Large', { status: 413 });
      }

      const signatureHeader = request.headers.get('X-Hub-Signature-256');
      const valid = await verifyMetaSignature(rawBody, signatureHeader, env.META_APP_SECRET);
      if (!valid) {
        return new Response('Invalid Signature', { status: 401 });
      }

      let payload: unknown;
      try {
        payload = JSON.parse(new TextDecoder().decode(rawBody));
      } catch {
        return new Response('Bad JSON', { status: 400 });
      }

      const deadlineMs = Date.now() + WORKER_DEADLINE_BUDGET_MS;
      ctx.waitUntil(
        handleWebhookEvent(payload, env, ctx, deadlineMs).catch((err) => {
          log('error', 'unhandled_webhook_error', {
            error: redactSecrets(err instanceof Error ? err.message : String(err), env),
            stack: err instanceof Error ? redactSecrets(err.stack || '', env) : undefined,
          });
        })
      );

      return new Response('EVENT_RECEIVED', {
        status: 200,
        headers: { 'X-Concierge-Build': BUILD_ID },
      });
    }

    return new Response('Method Not Allowed', { status: 405 });
  },
};

async function verifyMetaSignature(
  rawBody: ArrayBuffer,
  signatureHeader: string | null,
  appSecret: string
): Promise<boolean> {
  if (!signatureHeader || !signatureHeader.startsWith('sha256=') || !appSecret) return false;
  const expectedHex = signatureHeader.slice(7).toLowerCase();
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(appSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, rawBody);
  const actualHex = Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  if (actualHex.length !== expectedHex.length) return false;
  let diff = 0;
  for (let i = 0; i < actualHex.length; i++) {
    diff |= actualHex.charCodeAt(i) ^ expectedHex.charCodeAt(i);
  }
  return diff === 0;
}

// ============================================================================
// 2. SUPABASE POSTGREST HELPERS (RESILIENT TIMEOUTS & RETRIES)
// ============================================================================

function supabaseBase(env: Env): string {
  const base = String(env.SUPABASE_URL ?? '').trim().replace(/\/$/, '');
  if (!base) {
    throw new Error('Missing SUPABASE_URL environment variable');
  }
  return base;
}

function supabaseHeaders(env: Env, extra: Record<string, string> = {}): Record<string, string> {
  return {
    apikey: env.SUPABASE_SERVICE_ROLE_KEY,
    Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
    'Content-Type': 'application/json',
    ...extra,
  };
}

async function sbFetch(
  env: Env,
  pathWithQuery: string,
  init: RequestInit = {},
  timeoutMs = 7500,
  retries = 1
): Promise<Response> {
  const url = `${supabaseBase(env)}/rest/v1/${pathWithQuery}`;
  let lastErr: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (
        res.ok ||
        (res.status >= 400 && res.status < 500 && res.status !== 408 && res.status !== 429)
      ) {
        return res;
      }
      lastErr = new Error(`Supabase HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
    if (attempt < retries) await sleep(250 * (attempt + 1));
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

async function dbSelect<T>(env: Env, pathWithQuery: string): Promise<T[]> {
  const res = await sbFetch(env, pathWithQuery, {
    method: 'GET',
    headers: supabaseHeaders(env),
  });
  if (!res.ok) {
    throw new Error(`dbSelect(${pathWithQuery.split('?')[0]}) failed: ${res.status}`);
  }
  const data = await res.json();
  return Array.isArray(data) ? (data as T[]) : [];
}

async function dbInsert<T>(
  env: Env,
  table: string,
  body: Obj,
  ignoreDuplicates = false
): Promise<T | null> {
  const prefer = ignoreDuplicates
    ? 'resolution=ignore-duplicates,return=representation'
    : 'return=representation';
  const res = await sbFetch(env, table, {
    method: 'POST',
    headers: supabaseHeaders(env, { Prefer: prefer }),
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`dbInsert(${table}) failed: ${res.status}`);
  }
  const rows = await res.json();
  return Array.isArray(rows) && rows.length > 0 ? (rows[0] as T) : null;
}

async function dbPatch<T>(env: Env, pathWithQuery: string, patch: Obj): Promise<T | null> {
  const res = await sbFetch(env, pathWithQuery, {
    method: 'PATCH',
    headers: supabaseHeaders(env, { Prefer: 'return=representation' }),
    body: JSON.stringify(patch),
  });
  if (!res.ok) {
    throw new Error(`dbPatch(${pathWithQuery.split('?')[0]}) failed: ${res.status}`);
  }
  const rows = await res.json();
  return Array.isArray(rows) && rows.length > 0 ? (rows[0] as T) : null;
}

async function dbDelete<T>(env: Env, pathWithQuery: string): Promise<T[]> {
  const res = await sbFetch(env, pathWithQuery, {
    method: 'DELETE',
    headers: supabaseHeaders(env, { Prefer: 'return=representation' }),
  });
  if (!res.ok) {
    throw new Error(`dbDelete(${pathWithQuery.split('?')[0]}) failed: ${res.status}`);
  }
  const rows = await res.json();
  return Array.isArray(rows) ? (rows as T[]) : [];
}

// ============================================================================
// 3. WEBHOOK INGESTION, COEXISTENCE ECHO PAUSE & MULTI-MESSAGE BUFFER
// ============================================================================

async function handleWebhookEvent(
  payload: unknown,
  env: Env,
  ctx?: ExecutionContext,
  deadlineMs = Date.now() + WORKER_DEADLINE_BUDGET_MS
): Promise<void> {
  const root = obj(payload);
  const entries = arr(root?.entry);
  for (const entryItem of entries) {
    const changes = arr(obj(entryItem)?.changes);
    for (const changeItem of changes) {
      const change = obj(changeItem);
      const field = str(change?.field);
      const value = obj(change?.value);
      if (!value) continue;

      const phoneNumberId =
        str(obj(value.metadata)?.phone_number_id) || env.WHATSAPP_PHONE_NUMBER_ID;

      // WhatsApp Business App Coexistence: Owner manual reply echo -> pause AI 4 hours
      if (field === 'smb_message_echoes' || field === 'message_echoes') {
        const echoes = arr(value.message_echoes);
        for (const echoItem of echoes) {
          const echo = obj(echoItem);
          const recipient = str(echo?.to) || str(echo?.to_user_id);
          if (recipient) {
            await pauseAiForManualOwnerReply(phoneNumberId, recipient, env);
          }
        }
        continue;
      }

      const messages = arr(value.messages);
      if (messages.length === 0) continue;

      // Index contacts per wa_id / user_id so multi-customer batches attribute accurately
      const contactsBySender = new Map<string, { profileName: string | null; waId: string | null }>();
      const contacts = arr(value.contacts);
      for (const cItem of contacts) {
        const cObj = obj(cItem);
        if (!cObj) continue;
        const cWaId = str(cObj.wa_id) || null;
        const cUserId = str(cObj.user_id) || null;
        const cName = str(obj(cObj.profile)?.name).trim() || null;
        const entry = { profileName: cName, waId: cWaId };
        if (cWaId) contactsBySender.set(cWaId, entry);
        if (cUserId) contactsBySender.set(cUserId, entry);
      }

      for (const msgItem of messages) {
        const message = obj(msgItem);
        if (!message) continue;
        const senderKey = str(message.from) || str(message.from_user_id);
        const matchedContact =
          (senderKey ? contactsBySender.get(senderKey) : undefined) ||
          (contacts.length === 1
            ? {
                profileName: str(obj(obj(contacts[0])?.profile)?.name).trim() || null,
                waId: str(obj(contacts[0])?.wa_id) || null,
              }
            : { profileName: null, waId: null });

        await processSingleInboundMessage(
          message,
          phoneNumberId,
          matchedContact.waId,
          matchedContact.profileName,
          env,
          ctx,
          deadlineMs
        );
      }
    }
  }
}

async function pauseAiForManualOwnerReply(
  phoneNumberId: string,
  customerId: string,
  env: Env
): Promise<void> {
  const pausedUntil = new Date(Date.now() + PAUSE_MS).toISOString();
  const tenants = await dbSelect<Tenant>(
    env,
    `tenants?whatsapp_phone_id=eq.${pgEq(phoneNumberId)}&limit=1`
  );
  const filter =
    tenants.length > 0
      ? `conversations?customer_id=eq.${pgEq(customerId)}&tenant_id=eq.${uuid(tenants[0].id)}`
      : `conversations?customer_id=eq.${pgEq(customerId)}`;
  await dbPatch<Conversation>(env, filter, { ai_paused_until: pausedUntil }).catch(() => null);
  log('info', 'ai_paused_owner_echo', { customer: maskPii(customerId), pausedUntil });
}

async function processSingleInboundMessage(
  message: Obj,
  phoneNumberId: string,
  waId: string | null,
  profileName: string | null,
  env: Env,
  ctx?: ExecutionContext,
  deadlineMs = Date.now() + WORKER_DEADLINE_BUDGET_MS
): Promise<void> {
  const fireTyping = (wamid: string) => {
    const p = sendWhatsAppTypingIndicator(phoneNumberId, wamid, env);
    if (ctx) ctx.waitUntil(p);
    else void p;
  };
  const messageId = str(message.id);
  const rawFrom = str(message.from);
  const rawBsuid = str(message.from_user_id);
  const customerId = rawFrom || rawBsuid;
  if (!messageId || !customerId) return;

  // Idempotency claim
  const claimed = await dbInsert<{ message_id: string }>(
    env,
    'processed_messages',
    { message_id: messageId },
    true
  ).catch(() => null);
  if (!claimed) return;

  const msgType = str(message.type);
  let textBody = '';
  let mediaId: string | null = null;

  if (msgType === 'text') {
    textBody = str(obj(message.text)?.body).trim();
  } else if (msgType === 'button') {
    textBody = str(obj(message.button)?.text).trim();
  } else if (msgType === 'interactive') {
    const inter = obj(message.interactive);
    textBody =
      str(obj(inter?.button_reply)?.title).trim() ||
      str(obj(inter?.list_reply)?.title).trim();
  } else if (msgType === 'image') {
    mediaId = str(obj(message.image)?.id) || null;
    textBody = str(obj(message.image)?.caption).trim();
  } else if (msgType === 'audio') {
    mediaId = str(obj(message.audio)?.id) || null;
    textBody = '__VOICE_NOTE__';
  } else if (msgType === 'location') {
    const loc = obj(message.location);
    const locName = str(loc?.name).trim();
    const locAddr = str(loc?.address).trim();
    const lat = loc?.latitude;
    const lng = loc?.longitude;
    const desc = [locName, locAddr].filter(Boolean).join(', ') || `${lat}, ${lng}`;
    textBody = `[Customer shared location pin: ${desc}]`;
  } else if (msgType === 'reaction') {
    // Ignore emoji reactions silently so customers don't get nagged
    return;
  } else {
    const fallbackLang = await detectFallbackLanguageForCustomer(customerId, env);
    const unsupportedCopy =
      fallbackLang === 'Malaysian Bahasa Melayu'
        ? 'Maaf boss, boleh hantar mesej teks, voice note, atau gambar kereta supaya saya boleh bantu semak pakej dan slot?'
        : fallbackLang === 'Simplified Chinese' || fallbackLang === 'Traditional Chinese'
          ? '抱歉老板，请发送文字消息、语音或车辆照片，方便我为您查询配套与预约时段！'
          : fallbackLang === 'Tamil'
            ? 'மன்னிக்கவும் பாஸ், சேவை தொகுப்புகள் மற்றும் நேர ஸ்லாட்களைச் சரிபார்க்க உரைச் செய்தி, குரல் பதிவு அல்லது உங்கள் வாகனத்தின் புகைப்படத்தை அனுப்பவும்.'
            : 'Boss, could you send a text message, voice note, or a photo of your vehicle so I can check packages and slots for you?';
    await sendWhatsAppText(phoneNumberId, customerId, unsupportedCopy, env);
    return;
  }

  if (!textBody && !mediaId) return;

  // Trigger WhatsApp read receipt + 3-dot typing indicator non-blockingly upon message arrival
  fireTyping(messageId);

  // Insert into message_buffer to coalesce rapid multi-message bursts
  const buffered = await dbInsert<{ id: string }>(env, 'message_buffer', {
    customer_id: customerId,
    phone_number_id: phoneNumberId,
    text_body: textBody,
    media_id: mediaId,
  });

  await sleep(DEBOUNCE_MS);

  const bufferQueryBase = `message_buffer?customer_id=eq.${pgEq(customerId)}&phone_number_id=eq.${pgEq(phoneNumberId)}`;
  const realMsgFilter = `${bufferQueryBase}&text_body=neq.${pgEq(TURN_LOCK_TEXT)}`;
  const lockFilter = `${bufferQueryBase}&text_body=eq.${pgEq(TURN_LOCK_TEXT)}`;

  // Yield if a newer inbound message arrived during our debounce window
  const latestRows = await dbSelect<{ id: string }>(
    env,
    `${realMsgFilter}&order=created_at.desc,id.desc&limit=1`
  );
  if (buffered && latestRows.length > 0 && latestRows[0].id !== buffered.id) {
    return;
  }

  const inboundPhone = normalizePhoneDigits(rawFrom || waId);
  const contact: InboundContact = {
    phoneNumber: inboundPhone,
    bsuid: rawBsuid || null,
    profileName,
  };

  const maxPasses = 2;
  for (let pass = 0; pass < maxPasses; pass++) {
    // Only run a follow-up pass if >12s of Worker budget remains; otherwise let the follow-up message's own invocation handle it
    if (pass > 0) {
      if (remainingBudgetMs(deadlineMs, 12_000) <= 0) break;
      const pendingCheck = await dbSelect<{ id: string }>(
        env,
        `${realMsgFilter}&order=created_at.desc,id.desc&limit=1`
      ).catch(() => []);
      if (pendingCheck.length === 0) break;
      const anchorId = pendingCheck[0].id;
      await sleep(DEBOUNCE_MS);
      const afterSleepCheck = await dbSelect<{ id: string }>(
        env,
        `${realMsgFilter}&order=created_at.desc,id.desc&limit=1`
      ).catch(() => []);
      if (afterSleepCheck.length === 0 || afterSleepCheck[0].id !== anchorId) {
        break;
      }
    }

    // Serialize turns per customer within remaining budget (never block past deadlineMs - 8s)
    const lockWaitDeadline = Math.min(Date.now() + 14_000, deadlineMs - 8_000);
    while (Date.now() < lockWaitDeadline) {
      const activeLocks = await dbSelect<{ id: string; created_at: string }>(
        env,
        `${lockFilter}&order=created_at.asc,id.asc&limit=1`
      ).catch(() => []);
      if (activeLocks.length === 0) break;
      const lockAgeMs = Date.now() - new Date(activeLocks[0].created_at).getTime();
      if (Number.isFinite(lockAgeMs) && lockAgeMs > TURN_LOCK_TTL_MS) {
        await dbDelete(env, `message_buffer?id=eq.${pgEq(activeLocks[0].id)}`).catch(() => null);
        break;
      }
      fireTyping(messageId);
      await sleep(350);
    }

    // Acquire exclusive per-customer turn lock before reading conversation history or draining messages
    let turnLock = await dbInsert<{ id: string }>(env, 'message_buffer', {
      customer_id: customerId,
      phone_number_id: phoneNumberId,
      text_body: TURN_LOCK_TEXT,
      media_id: null,
    }).catch(() => null);

    if (!turnLock?.id) {
      if (remainingBudgetMs(deadlineMs, 6_000) <= 0) break;
      await sleep(300);
      continue;
    }

    const earliestLocks = await dbSelect<{ id: string }>(
      env,
      `${lockFilter}&order=created_at.asc,id.asc&limit=1`
    ).catch(() => []);
    if (earliestLocks.length > 0 && earliestLocks[0].id !== turnLock.id) {
      await dbDelete(env, `message_buffer?id=eq.${pgEq(turnLock.id)}`).catch(() => null);
      turnLock = null;
      if (remainingBudgetMs(deadlineMs, 6_000) <= 0) break;
      await sleep(350);
      continue;
    }

    let shouldBreakAfterRelease = false;
    try {
      const drained = await dbDelete<{
        id: string;
        text_body: string;
        media_id: string | null;
        created_at: string;
      }>(env, realMsgFilter);
      if (drained.length === 0) {
        shouldBreakAfterRelease = true;
      } else {
        drained.sort((a, b) => {
          const diff = new Date(a.created_at).getTime() - new Date(b.created_at).getTime();
          return diff !== 0 ? diff : String(a.id).localeCompare(String(b.id));
        });

        const combinedLines: string[] = [];
        const imageMediaIds: string[] = [];
        const audioMediaIds: string[] = [];
        let hasVoiceNote = false;

        for (const row of drained) {
          if (row.text_body === '__VOICE_NOTE__') {
            hasVoiceNote = true;
            if (row.media_id) audioMediaIds.push(row.media_id);
          } else {
            if (row.media_id) imageMediaIds.push(row.media_id);
            if (row.text_body) combinedLines.push(row.text_body);
          }
        }

        // Refresh typing indicator non-blockingly before media download & Gemini generation
        fireTyping(messageId);

        // Native Gemini multimodal transcription for up to 2 voice notes in a burst
        const transcripts: string[] = [];
        for (const aId of audioMediaIds.slice(0, 2)) {
          if (remainingBudgetMs(deadlineMs, 6_500) <= 0) break;
          const downloadedAudio = await downloadWhatsAppMedia(aId, env);
          if (downloadedAudio) {
            const transcript = await transcribeAudioWithGemini(
              downloadedAudio.bytes,
              downloadedAudio.mimeType,
              env,
              deadlineMs
            );
            if (transcript) {
              transcripts.push(transcript);
              combinedLines.push(transcript);
            }
          }
        }
        const transcribedVoiceText = transcripts.length > 0 ? transcripts.join(' ') : null;

        // Download up to 3 vehicle photos for Gemini multimodal inspection
        const images: ImageInput[] = [];
        for (const mId of imageMediaIds.slice(0, 3)) {
          if (remainingBudgetMs(deadlineMs, 6_500) <= 0) break;
          const downloaded = await downloadWhatsAppMedia(mId, env);
          if (downloaded) {
            images.push({
              base64: arrayBufferToBase64(downloaded.bytes),
              mimeType: downloaded.mimeType,
            });
          }
        }

        const rawCombinedText = combinedLines.join('\n').trim();
        const photoSent = imageMediaIds.length > 0;

        if (photoSent && images.length === 0 && !rawCombinedText) {
          await sendWhatsAppText(
            phoneNumberId,
            customerId,
            'Sorry boss, I couldn’t load the car photo properly just now. Could you send the photo again? I can check the vehicle condition and suggest the right package.',
            env
          );
        } else if (hasVoiceNote && !transcribedVoiceText && !rawCombinedText && images.length === 0) {
          const fallbackLang = await detectFallbackLanguageForCustomer(customerId, env);
          await sendWhatsAppText(
            phoneNumberId,
            customerId,
            SYSTEM_COPY[fallbackLang].audioRetry,
            env
          );
        } else {
          const effectiveUserText =
            rawCombinedText ||
            (photoSent
              ? 'Please identify my vehicle tier/model and visible condition from this photo and recommend suitable packages.'
              : '');

          if (effectiveUserText || images.length > 0) {
            try {
              await executeConciergeTurn({
                phoneNumberId,
                customerId,
                contact,
                rawText: effectiveUserText,
                latestText: combinedLines[combinedLines.length - 1] || effectiveUserText,
                latestMessageId: messageId,
                images,
                photoSent,
                audioText: transcribedVoiceText,
                env,
                ctx,
                deadlineMs,
              });
            } catch (turnErr) {
              log('error', 'execute_concierge_turn_failed', {
                customer: maskPii(customerId),
                error: redactSecrets(
                  turnErr instanceof Error ? turnErr.message : String(turnErr),
                  env
                ),
              });
              const fallbackLang = await detectFallbackLanguageForCustomer(customerId, env);
              await sendWhatsAppText(
                phoneNumberId,
                customerId,
                SYSTEM_COPY[fallbackLang].transientOutage,
                env
              );
            }
          }
        }
      }
    } finally {
      if (turnLock?.id) {
        await dbDelete(env, `message_buffer?id=eq.${pgEq(turnLock.id)}`).catch(() => null);
      }
    }

    if (shouldBreakAfterRelease) break;
  }
}

// ============================================================================
// 4. TENANT, CONVERSATION & CUSTOMER PROFILE RESOLUTION
// ============================================================================

async function detectFallbackLanguageForCustomer(
  customerId: string,
  env: Env
): Promise<Language> {
  try {
    const convs = await dbSelect<Conversation>(
      env,
      `conversations?customer_id=eq.${pgEq(customerId)}&order=last_message_at.desc&limit=1`
    );
    if (convs.length > 0 && Array.isArray(convs[0].history_json)) {
      return detectLanguage('', convs[0].history_json);
    }
  } catch {
    // Fall back to Malaysian English
  }
  return 'Malaysian English';
}

async function resolveTenant(
  phoneNumberId: string,
  customerId: string,
  rawText: string,
  env: Env
): Promise<{
  tenant: Tenant;
  demoCode: string | null;
  cleanedText: string;
  isReset: boolean;
  isBareDemoOrReset: boolean;
}> {
  const trimmed = String(rawText ?? '').trim();
  const isReset = RESET_RE.test(trimmed);
  const demoMatch = DEMO_RE.exec(trimmed);

  // 1. Explicit DEMO <CODE> prefix
  if (demoMatch) {
    const code = demoMatch[1].toUpperCase();
    const remainder = (demoMatch[2] || '').trim();
    const matched = await dbSelect<Tenant>(
      env,
      `tenants?demo_code=eq.${pgEq(code)}&limit=1`
    );
    if (matched.length > 0) {
      return {
        tenant: matched[0],
        demoCode: code,
        cleanedText: remainder || 'Show me all available studio packages.',
        isReset: true,
        isBareDemoOrReset: remainder.length === 0,
      };
    }
  }

  // 2. Production multi-tenant lookup by WhatsApp Phone Number ID
  const byPhone = await dbSelect<Tenant>(
    env,
    `tenants?whatsapp_phone_id=eq.${pgEq(phoneNumberId)}&limit=1`
  );
  if (byPhone.length > 0) {
    return {
      tenant: byPhone[0],
      demoCode: null,
      cleanedText: isReset ? 'Show me all available studio packages.' : trimmed,
      isReset,
      isBareDemoOrReset: isReset,
    };
  }

  // 3. Latest conversation tenant for this customer
  const latestConvs = await dbSelect<Conversation>(
    env,
    `conversations?customer_id=eq.${pgEq(customerId)}&order=last_message_at.desc&limit=1`
  ).catch(() => []);
  if (latestConvs.length > 0 && latestConvs[0].tenant_id) {
    const byLatestConv = await dbSelect<Tenant>(
      env,
      `tenants?id=eq.${uuid(latestConvs[0].tenant_id)}&limit=1`
    ).catch(() => []);
    if (byLatestConv.length > 0) {
      return {
        tenant: byLatestConv[0],
        demoCode: null,
        cleanedText: isReset ? 'Show me all available studio packages.' : trimmed,
        isReset,
        isBareDemoOrReset: isReset,
      };
    }
  }

  // 4. APEX sandbox tenant fallback
  const apexTenant = await dbSelect<Tenant>(
    env,
    `tenants?demo_code=eq.APEX&limit=1`
  ).catch(() => []);
  if (apexTenant.length > 0) {
    return {
      tenant: apexTenant[0],
      demoCode: null,
      cleanedText: isReset ? 'Show me all available studio packages.' : trimmed,
      isReset,
      isBareDemoOrReset: isReset,
    };
  }

  // 5. First configured tenant fallback
  const fallback = await dbSelect<Tenant>(env, `tenants?order=created_at.asc&limit=1`);
  if (fallback.length === 0) {
    throw new Error('No tenant configured in Supabase tenants table');
  }
  return {
    tenant: fallback[0],
    demoCode: null,
    cleanedText: isReset ? 'Show me all available studio packages.' : trimmed,
    isReset,
    isBareDemoOrReset: isReset,
  };
}

async function resolveOrCreateConversation(
  tenantId: string,
  customerId: string,
  isReset: boolean,
  isDemoSwitch: boolean,
  env: Env
): Promise<Conversation> {
  const compositeFilter = `conversations?customer_id=eq.${pgEq(customerId)}&tenant_id=eq.${uuid(tenantId)}&limit=1`;
  const existing = await dbSelect<Conversation>(env, compositeFilter);

  if (existing.length > 0) {
    const conv = existing[0];
    if (isReset || isDemoSwitch) {
      const nowIso = new Date().toISOString();
      const patched = await dbPatch<Conversation>(
        env,
        `conversations?id=eq.${uuid(conv.id)}&tenant_id=eq.${uuid(tenantId)}`,
        {
          history_json: [],
          lead_status: 'new',
          ai_paused_until: null,
          last_message_at: nowIso,
        }
      );
      return (
        patched || {
          ...conv,
          history_json: [],
          lead_status: 'new',
          ai_paused_until: null,
          last_message_at: nowIso,
        }
      );
    }
    return {
      ...conv,
      history_json: Array.isArray(conv.history_json) ? conv.history_json : [],
    };
  }

  const nowIso = new Date().toISOString();
  const created = await dbInsert<Conversation>(
    env,
    'conversations',
    {
      customer_id: customerId,
      tenant_id: tenantId,
      history_json: [],
      lead_status: 'new',
      ai_paused_until: null,
      last_message_at: nowIso,
    },
    true
  );

  if (created) {
    return {
      ...created,
      history_json: Array.isArray(created.history_json) ? created.history_json : [],
    };
  }

  const refetched = await dbSelect<Conversation>(env, compositeFilter);
  if (refetched.length > 0) {
    return {
      ...refetched[0],
      history_json: Array.isArray(refetched[0].history_json) ? refetched[0].history_json : [],
    };
  }

  throw new Error('Failed to create or fetch conversation row');
}

async function resolveCustomerProfile(
  tenantId: string,
  customerId: string,
  contact: InboundContact,
  env: Env
): Promise<CustomerProfile | null> {
  try {
    const rows = await dbSelect<CustomerProfile>(
      env,
      `customers?tenant_id=eq.${uuid(tenantId)}&customer_id=eq.${pgEq(customerId)}&limit=1`
    );
    if (rows.length > 0) {
      const p = rows[0];
      const patch: Obj = {};
      if (!p.phone_number && contact.phoneNumber) patch.phone_number = contact.phoneNumber;
      if (!p.bsuid && contact.bsuid) patch.bsuid = contact.bsuid;
      if (Object.keys(patch).length > 0) {
        const updated = await dbPatch<CustomerProfile>(
          env,
          `customers?id=eq.${uuid(p.id)}&tenant_id=eq.${uuid(tenantId)}`,
          patch
        );
        return updated || { ...p, ...patch };
      }
      return p;
    }

    const inserted = await dbInsert<CustomerProfile>(
      env,
      'customers',
      {
        tenant_id: tenantId,
        customer_id: customerId,
        phone_number: contact.phoneNumber,
        bsuid: contact.bsuid,
        full_name: null,
        visit_count: 0,
        vehicles: [],
      },
      true
    );
    return inserted;
  } catch {
    return null;
  }
}

async function syncCustomerProfile(
  tenantId: string,
  customerId: string,
  patch: {
    fullName?: string;
    phoneNumber?: string;
    vehicleModel?: string;
    serviceName?: string;
    incrementVisit?: boolean;
  },
  env: Env
): Promise<void> {
  try {
    const rows = await dbSelect<CustomerProfile>(
      env,
      `customers?tenant_id=eq.${uuid(tenantId)}&customer_id=eq.${pgEq(customerId)}&limit=1`
    );
    if (rows.length === 0) return;
    const existing = rows[0];
    const dbUpdate: Obj = {};
    if (patch.fullName && isValidCustomerName(patch.fullName)) {
      dbUpdate.full_name = String(patch.fullName).trim();
    }
    if (patch.phoneNumber && isValidPhoneNumber(patch.phoneNumber)) {
      dbUpdate.phone_number = normalizePhoneNumber(patch.phoneNumber);
    }
    if (patch.vehicleModel && String(patch.vehicleModel).trim()) {
      const currentVehicles = Array.isArray(existing.vehicles) ? [...existing.vehicles] : [];
      const normModel = String(patch.vehicleModel).trim();
      if (
        !currentVehicles.some((v) => String(v.model ?? '').toLowerCase() === normModel.toLowerCase())
      ) {
        currentVehicles.push({
          model: normModel,
          tier: inferVehicleTierFromText(normModel) || undefined,
        });
      }
      dbUpdate.vehicles = currentVehicles.slice(-5);
    }
    if (patch.serviceName) {
      dbUpdate.last_service_name = patch.serviceName;
      dbUpdate.last_service_at = new Date().toISOString();
    }
    if (patch.incrementVisit) {
      dbUpdate.visit_count = (existing.visit_count || 0) + 1;
    }
    if (Object.keys(dbUpdate).length > 0) {
      await dbPatch(
        env,
        `customers?id=eq.${uuid(existing.id)}&tenant_id=eq.${uuid(tenantId)}`,
        dbUpdate
      );
    }
  } catch (err) {
    log('warn', 'customer_profile_sync_warn', {
      error: redactSecrets(err instanceof Error ? err.message : String(err), env),
    });
  }
}

// ============================================================================
// 5. PRECISION MALAYSIAN LANGUAGE DETECTION & SERVICE REFERENCE RESOLUTION
// ============================================================================

function stripDemoPrefix(text: string): string {
  const m = DEMO_RE.exec(String(text ?? '').trim());
  if (m) return (m[2] || '').trim();
  return String(text ?? '').trim();
}

function detectLanguage(text: string, history: ChatTurn[]): Language {
  const t = String(text ?? '').trim();

  // 1. Explicit language-switch requests always take highest priority
  if (
    /\b(?:cakap\s+(?:melayu|malay|bm)|bahasa\s+(?:melayu|malaysia)|in\s+(?:malay|bm)|guna\s+bm|pakai\s+bm|bm\s+(?:please|pls)|malay\s+(?:please|pls)|speak\s+malay|reply\s+in\s+(?:malay|bm))\b/i.test(
      t
    )
  ) {
    return 'Malaysian Bahasa Melayu';
  }
  if (
    /\b(?:speak\s+english|in\s+english|cakap\s+english|bahasa\s+inggeris|english\s+please|english\s+pls|reply\s+in\s+english)\b/i.test(
      t
    )
  ) {
    return 'Malaysian English';
  }
  if (/(?:说中文|讲中文|用中文|说华语|讲华语|用华语|华语|華語|講中文|用華語|說華語|講華語)/u.test(t)) {
    return TRADITIONAL_CJK_RE.test(t) ? 'Traditional Chinese' : 'Simplified Chinese';
  }
  if (
    /[\u0b80-\u0bff]/u.test(t) ||
    /\b(?:speak\s+tamil|in\s+tamil|tamil\s+please|tamil\s+pls|தமிழ்)\b/i.test(t)
  ) {
    return 'Tamil';
  }

  // 2. CJK Script detection (Simplified vs Traditional Chinese)
  if (/[\u4e00-\u9fff]/u.test(t)) {
    return TRADITIONAL_CJK_RE.test(t) ? 'Traditional Chinese' : 'Simplified Chinese';
  }

  const clean = stripDemoPrefix(t);
  const tokens = clean
    .toLowerCase()
    .replace(/[^a-z0-9'\s]/g, ' ')
    .split(/\s+/)
    .filter(Boolean);

  // 3. Single-word continuation tokens ("tomorrow", "ok", "yes", "sedan") inherit active session language
  if (tokens.length === 1 && SHORT_CONTINUATION_TOKENS.has(tokens[0]) && history.length > 0) {
    for (let i = history.length - 1; i >= 0; i--) {
      if (history[i].role === 'user') {
        const prev = String(history[i].text ?? '').trim();
        if (prev && prev !== '__VOICE_NOTE__') {
          return detectLanguage(prev, history.slice(0, i));
        }
      }
    }
  }

  const bmHits = tokens.filter((w) => BM_CORE_WORDS.has(w));
  const enHits = tokens.filter((w) => EN_CORE_WORDS.has(w));
  const loanwordHits = tokens.filter((w) => SHARED_AUTO_LOANWORDS.has(w));

  const hasStrongBmPhrase =
    /\b(?:kat\s+mana|kat\s+mane|pukul\s+berapa|pukul\s+\d|hari\s+ni|terima\s+kasih|nak\s+tanya|nak\s+buat|nak\s+tempah|nak\s+booking|nak\s+book|boleh\s+book|boleh\s+tak|ada\s+tak|ade\s+tak|brp\s+harga|berapa\s+harga|nama\s+saya|no\s+tel|nombor\s+telefon)\b/i.test(
      clean
    );

  if (hasStrongBmPhrase && bmHits.length >= enHits.length) {
    return 'Malaysian Bahasa Melayu';
  }

  if (bmHits.length >= 2 && bmHits.length >= enHits.length) {
    return 'Malaysian Bahasa Melayu';
  }

  if (bmHits.length === 1 && enHits.length === 0 && tokens.length <= 5) {
    return 'Malaysian Bahasa Melayu';
  }

  if (enHits.length >= 1 && enHits.length > bmHits.length) {
    return 'Malaysian English';
  }

  if (enHits.length === 0 && bmHits.length === 0 && loanwordHits.length >= 1 && history.length === 0) {
    return 'Malaysian English';
  }

  // 4. Entity-only / numeric turns ("10am", "Ahmad", "012-3456789", "Honda Civic", "no 2") preserve active session language
  for (let i = history.length - 1; i >= 0; i--) {
    if (history[i].role === 'user') {
      const prev = String(history[i].text ?? '').trim();
      if (!prev || prev === '__VOICE_NOTE__') continue;
      return detectLanguage(prev, history.slice(0, i));
    }
  }

  return 'Malaysian English';
}

function formatPriceDisplay(service: Service, lang: Language): string {
  if (!service.base_price || Number(service.base_price) <= 0) {
    return lang === 'Malaysian Bahasa Melayu'
      ? 'Custom quote (semakan di studio)'
      : lang === 'Simplified Chinese' || lang === 'Traditional Chinese'
        ? '需到店评估报价'
        : lang === 'Tamil'
          ? 'நேரடி ஆய்வுக்குப் பின் கட்டணம்'
          : 'Custom quote (upon inspection)';
  }
  const currency = String(service.currency || 'MYR').toUpperCase();
  return `${currency} ${Number(service.base_price).toFixed(0)}`;
}

function formatVehicleTierLabel(tier: string | null | undefined, lang: Language): string {
  const key = String(tier ?? 'all').toLowerCase().trim();
  if (key === 'sedan') return 'Sedan';
  if (key === 'suv_mpv' || key === 'suv' || key === 'mpv') return 'SUV / MPV';
  if (key === 'coupe') return 'Coupe';
  if (key === 'pickup' || key === '4x4') return 'Pickup / 4x4';
  if (lang === 'Malaysian Bahasa Melayu') return 'Semua Kenderaan';
  if (lang === 'Simplified Chinese' || lang === 'Traditional Chinese') return '通用车型';
  if (lang === 'Tamil') return 'அனைத்து வாகனங்கள்';
  return 'All Vehicles';
}

function sanitizeLineText(text: string): string {
  return String(text ?? '')
    .replace(/\s*[—–]\s*/g, ', ')
    .replace(/\s+/g, ' ')
    .trim();
}

function formatStructuredServiceCatalog(
  services: Service[],
  lang: Language
): { text: string; orderedIds: string[] } {
  const active = services.filter((s) => s.is_active !== false);
  if (active.length === 0) {
    return { text: '', orderedIds: [] };
  }

  const tierOrder = ['sedan', 'suv_mpv', 'coupe', 'pickup', 'all'];
  const grouped = new Map<string, Service[]>();

  for (const s of active) {
    const rawTier = String(s.vehicle_tier || 'all').toLowerCase().trim();
    const bucket = tierOrder.includes(rawTier) ? rawTier : 'all';
    const list = grouped.get(bucket) || [];
    list.push(s);
    grouped.set(bucket, list);
  }

  const presentTiers = tierOrder.filter((t) => (grouped.get(t)?.length ?? 0) > 0);
  const showTierHeaders = presentTiers.length > 1;
  const priceLabel =
    lang === 'Malaysian Bahasa Melayu'
      ? 'Harga'
      : lang === 'Simplified Chinese' || lang === 'Traditional Chinese'
        ? '价格'
        : lang === 'Tamil'
          ? 'கட்டணம்'
          : 'Price';
  const durationLabel =
    lang === 'Malaysian Bahasa Melayu'
      ? 'Tempoh'
      : lang === 'Simplified Chinese' || lang === 'Traditional Chinese'
        ? '时长'
        : lang === 'Tamil'
          ? 'நேரம்'
          : 'Duration';
  const minsUnit =
    lang === 'Malaysian Bahasa Melayu'
      ? 'minit'
      : lang === 'Simplified Chinese' || lang === 'Traditional Chinese'
        ? '分钟'
        : lang === 'Tamil'
          ? 'நிமிடங்கள்'
          : 'mins';

  const sections: string[] = [];
  const orderedIds: string[] = [];
  let counter = 1;

  for (const tierKey of presentTiers) {
    const groupServices = grouped.get(tierKey) || [];
    const tierTitle = formatVehicleTierLabel(tierKey, lang);
    const lines: string[] = [];

    if (showTierHeaders || tierKey !== 'all') {
      lines.push(`*${tierTitle}*`);
    }

    for (const s of groupServices) {
      orderedIds.push(s.id);
      const cleanName = sanitizeLineText(s.name);
      const priceText = formatPriceDisplay(s, lang);
      const durText =
        Number(s.duration_mins) > 0 ? ` | ${durationLabel}: ${s.duration_mins} ${minsUnit}` : '';
      const desc = sanitizeLineText(s.description || '');

      lines.push(`*${counter}. ${cleanName}*`);
      lines.push(`• ${priceLabel}: *${priceText}*${durText}`);
      if (desc) {
        lines.push(`• ${desc}`);
      }
      lines.push('');
      counter++;
    }

    sections.push(lines.join('\n').trim());
  }

  return {
    text: sections.join('\n\n').trim(),
    orderedIds,
  };
}

function inferVehicleTierFromText(text: string): string | null {
  const t = String(text ?? '').toLowerCase();
  if (
    /\b(?:suv|mpv|crossover|fortuner|harrier|vellfire|alphard|cr-?v|hr-?v|br-?v|wr-?v|x50|x70|x90|ativa|exora|alza|aruz|innova|rush|avanza|veloz|corolla\s*cross|yaris\s*cross|glc|gle|gls|eqa|eqb|eqc|x1|x3|x5|x7|ix|ix1|ix3|cayenne|macan|escalade|rx350|nx|cx-?3|cx-?30|cx-?5|cx-?8|cx-?9|x-?trail|serena|livina|odyssey|stepwgn|wish|stream|staria|carnival|sorento|sportage|seltos|santa\s*fe|tucson|palisade|forester|xv|outlander|pajero|xpander|ertiga|tiguan|touareg|q3|q5|q7|q8|urus|defender|discovery|range\s*rover|evoque|velar|land\s*cruiser|prado|atto\s*3|omoda|tiggo|jaecoo|j7|h6|jolion|tank\s*300|xc40|xc60|xc90|model\s*y|model\s*x|2008|3008|5008)\b/.test(
      t
    )
  ) {
    return 'suv_mpv';
  }
  if (
    /\b(?:hilux|ranger|triton|navara|d-?max|bt-?50|amarok|colorado|gladiator|f-?150|tacoma|tundra|cybertruck|pickup|pick-?up|4x4|raptor)\b/.test(
      t
    )
  ) {
    return 'pickup';
  }
  if (
    /\b(?:coupe|gr86|86|brz|supra|mustang|cayman|911|gtr|gt-?r|350z|370z|400z|z4|m2|m4|amg\s*gt|mx-?5|miata|s2000|rx-?7|rx-?8|nsx|lc500|rc350|rcf|corvette|camaro|challenger|huracan|aventador|488|f8|roma|emira|elise|exige|droptail)\b/.test(
      t
    )
  ) {
    return 'coupe';
  }
  if (
    /\b(?:sedan|hatchback|civic|city|camry|accord|vios|yaris|myvi|axia|bezza|saga|persona|s70|iriz|wira|waja|satria|inspira|preve|suprima|perdana|kelisa|kenari|kancil|viva|bmw\s*3|bmw\s*5|bmw\s*7|320i|330i|330e|520i|530i|530e|s580|s-?class|c-?class|e-?class|a-?class|c200|c300|e200|e300|a180|a200|a250|cla|cls|a4|a6|mazda\s*3|mazda\s*2|mazda\s*6|altis|corolla|prius|jazz|almera|sylphy|teana|sonata|elantra|cerato|k3|k5|optima|forte|rio|picanto|jetta|passat|golf|polo|arteon|mini\s*cooper|cooper|is250|is300|es250|ls500|model\s*3|model\s*s|byd\s*seal|byd\s*dolphin|dolphin|s60|s90|emeya)\b/.test(
      t
    )
  ) {
    return 'sedan';
  }
  return null;
}

function matchCatalogServiceForVehicle(
  services: Service[],
  serviceName: string,
  vehicleModel: string,
  savedVehicles: Array<{ model: string; tier?: string }>
): Service | null {
  const active = services.filter((s) => s.is_active !== false);
  const query = serviceName.toLowerCase().trim();
  if (!query) return null;

  const inferredTier =
    inferVehicleTierFromText(vehicleModel) ||
    (savedVehicles.length > 0
      ? savedVehicles[savedVehicles.length - 1].tier ||
        inferVehicleTierFromText(savedVehicles[savedVehicles.length - 1].model)
      : null);

  const exactMatches = active.filter((s) => String(s.name ?? '').toLowerCase().trim() === query);
  const partialMatches =
    exactMatches.length > 0
      ? exactMatches
      : active.filter((s) => String(s.name ?? '').toLowerCase().includes(query));

  if (partialMatches.length === 0) return null;
  if (partialMatches.length === 1) return partialMatches[0];

  if (inferredTier) {
    const exactTier = partialMatches.find((s) => s.vehicle_tier === inferredTier);
    if (exactTier) return exactTier;
    const allTier = partialMatches.find((s) => s.vehicle_tier === 'all');
    if (allTier) return allTier;
  }

  return partialMatches[0];
}

function resolveReferencedServices(
  latestText: string,
  history: ChatTurn[],
  services: Service[],
  savedVehicles: Array<{ model: string; tier?: string }>
): {
  matchedServices: Service[];
  resolvedByNumber: boolean;
  inferredTier: string | null;
} {
  const active = services.filter((s) => s.is_active !== false);
  const safeLatest = String(latestText ?? '');
  const inferredTier =
    inferVehicleTierFromText(safeLatest) ||
    (savedVehicles.length > 0
      ? savedVehicles[savedVehicles.length - 1].tier ||
        inferVehicleTierFromText(savedVehicles[savedVehicles.length - 1].model)
      : null);

  // 1. Numbered selection ("No 2", "nombor 10", "pakej 12", "#2", "2号", or embedded "nak pakej 2 esok")
  const standaloneNumMatch = safeLatest
    .trim()
    .match(
      /^(?:(?:nak|pilih|choose|option|no\.?|nombor|number|pakej|package|#)\s*)*([1-9]\d?)(?:\s*(?:号|號|tu|ni|please|pls|boss|bos))?[.!?]*$/i
    );
  const embeddedNumMatch =
    standaloneNumMatch ||
    safeLatest.match(/\b(?:no\.?|nombor|number|pakej|package|option|#)\s*([1-9]\d?)\b/i);

  if (embeddedNumMatch) {
    const idx = parseInt(embeddedNumMatch[1], 10) - 1;
    for (let i = history.length - 1; i >= 0; i--) {
      const ids = history[i].menu_service_ids;
      if (Array.isArray(ids) && ids.length > idx) {
        const found = active.find((s) => s.id === ids[idx]);
        if (found) {
          return { matchedServices: [found], resolvedByNumber: true, inferredTier };
        }
      }
    }
    const groupedOrderedIds = formatStructuredServiceCatalog(active, 'Malaysian English').orderedIds;
    if (idx >= 0 && idx < groupedOrderedIds.length) {
      const found = active.find((s) => s.id === groupedOrderedIds[idx]);
      if (found) {
        return { matchedServices: [found], resolvedByNumber: true, inferredTier };
      }
    }
  }

  // 2. Keyword + automotive synonym match on catalog names & descriptions
  const rawTokens = safeLatest
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .split(/\s+/)
    .filter(
      (w) =>
        (w.length >= 4 || ['oil', 'ppf', 'wax', 'suv', 'mpv'].includes(w)) &&
        ![
          'nak', 'buat', 'tukar', 'yang', 'yamg', 'untuk', 'harga', 'berape', 'berapa',
          'boleh', 'book', 'slot', 'package', 'pakej', 'please', 'want', 'show',
          'available', 'slots', 'car', 'kereta', 'sedan', 'esok', 'harini', 'hari',
        ].includes(w)
    );

  const SYNONYM_MAP: Record<string, string[]> = {
    oil: ['oil', 'fluid', 'flush', 'flushes', 'lubricant', 'mechanical', 'maintenance', 'diagnostic'],
    minyak: ['oil', 'fluid', 'flush', 'flushes', 'lubricant', 'mechanical', 'maintenance', 'diagnostic'],
    change: ['change', 'flush', 'flushes', 'replacement', 'service', 'mechanical'],
    tint: ['tint', 'tinted', 'window', 'film', 'solar'],
    tinted: ['tint', 'tinted', 'window', 'film', 'solar'],
    tinting: ['tint', 'tinted', 'window', 'film', 'solar'],
    gelap: ['tint', 'tinted', 'window', 'film', 'solar'],
    coat: ['coat', 'coating', 'ceramic', 'graphene'],
    coating: ['coat', 'coating', 'ceramic', 'graphene'],
    ceramic: ['ceramic', 'graphene', 'coating'],
    polish: ['polish', 'polishing', 'correction', 'paint', 'gloss', 'swirl'],
    polishing: ['polish', 'polishing', 'correction', 'paint', 'gloss', 'swirl'],
    kilat: ['polish', 'polishing', 'correction', 'paint', 'gloss'],
    cushiok: ['interior', 'cabin', 'leather', 'steam', 'sanitize', 'detail', 'detailing'],
    kusyen: ['interior', 'cabin', 'leather', 'steam', 'sanitize', 'detail', 'detailing'],
    interior: ['interior', 'cabin', 'leather', 'steam', 'sanitize', 'detail', 'detailing'],
    wash: ['wash', 'cuci', 'detail', 'detailing'],
    cuci: ['wash', 'cuci', 'detail', 'detailing'],
    repair: ['repair', 'repairs', 'mechanical', 'diagnostic'],
    engine: ['engine', 'mechanical', 'diagnostic', 'fluid'],
    enjin: ['engine', 'mechanical', 'diagnostic', 'fluid'],
  };

  const cleanTokens = Array.from(new Set(rawTokens.flatMap((t) => SYNONYM_MAP[t] || [t])));

  if (cleanTokens.length > 0) {
    const scored = active
      .map((svc) => {
        const hay = `${svc.name} ${svc.description || ''}`.toLowerCase();
        let score = 0;
        for (const tok of cleanTokens) {
          if (hay.includes(tok)) {
            score += 3;
          } else if (
            hay.split(/\s+/).some((word) => word.length >= 4 && levenshtein(tok, word) <= 2)
          ) {
            score += 2;
          }
        }
        if (inferredTier && (svc.vehicle_tier === inferredTier || svc.vehicle_tier === 'all')) {
          score += 1;
        }
        return { svc, score };
      })
      .filter((x) => x.score >= 2)
      .sort((a, b) => b.score - a.score);

    if (scored.length > 0) {
      const topScore = scored[0].score;
      const topMatches = scored.filter((x) => x.score >= topScore - 1).map((x) => x.svc);
      return { matchedServices: topMatches.slice(0, 4), resolvedByNumber: false, inferredTier };
    }
  }

  return { matchedServices: [], resolvedByNumber: false, inferredTier };
}

function levenshtein(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array(b.length + 1).fill(0)
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

// ============================================================================
// 6. VALIDATION HELPERS FOR CUSTOMER NAME & PHONE NUMBER
// ============================================================================

function isValidCustomerName(name: string | null | undefined): boolean {
  if (!name) return false;
  const cleaned = String(name).trim().replace(/\s+/g, ' ');
  if (cleaned.length < 2 || cleaned.length > 80) return false;
  if (/^\d+$/.test(cleaned)) return false;
  if (GENERIC_NAME_BLOCKLIST.has(cleaned.toLowerCase())) return false;
  return true;
}

function normalizePhoneDigits(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const digits = String(raw).replace(/[^0-9]/g, '');
  if (digits.length < 8 || digits.length > 15) return null;
  return digits;
}

function normalizePhoneNumber(raw: string): string {
  const trimmed = String(raw ?? '').trim();
  const digits = trimmed.replace(/[^0-9]/g, '');
  if (digits.startsWith('6001') && digits.length >= 12) {
    return `+60${digits.slice(3)}`;
  }
  if (digits.startsWith('01') && (digits.length === 10 || digits.length === 11)) {
    return `+60${digits.slice(1)}`;
  }
  if (digits.startsWith('60') && digits.length >= 10) {
    return `+${digits}`;
  }
  if (trimmed.startsWith('+') && digits.length >= 8) {
    return `+${digits}`;
  }
  return digits;
}

function isValidPhoneNumber(phone: string | null | undefined): boolean {
  if (!phone) return false;
  const digits = String(phone).replace(/[^0-9]/g, '');
  if (digits.length < 8 || digits.length > 15) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  return true;
}

// ============================================================================
// 7. FIXED ANSWERING INTEGRITY PROMPT & RUNTIME CONTEXT
// ============================================================================

function resolveVerifiedDepositLink(raw: string | null | undefined): string | null {
  const s = String(raw ?? '').trim();
  if (!s) return null;
  try {
    const parsed = new URL(s);
    if (parsed.protocol !== 'https:') return null;
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'example.com' ||
      host.endsWith('.example.com') ||
      host === 'example.org' ||
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host.includes('placeholder')
    ) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function formatOptionalProfileField(val: string | string[] | null | undefined): string | null {
  if (Array.isArray(val)) {
    const items = val.map((v) => String(v ?? '').trim()).filter(Boolean);
    return items.length > 0 ? items.join(', ') : null;
  }
  const s = String(val ?? '').trim();
  return s || null;
}

function detectUnverifiedStudioFactQuery(text: string, tenant: Tenant): string[] {
  const t = String(text ?? '').toLowerCase();
  const missingTopics: string[] = [];

  if (
    !formatOptionalProfileField(tenant.amenities) &&
    /\b(?:coffee|kopi|teh|tea|drink|drinks|minuman|air|water|cafe|waiting|tunggu|lounge|ruang\s+menunggu|tempat\s+tunggu|sudut\s+rehat|sofa|kerusi|chair|wifi|wi-fi|internet|surau|solat|prayer|aircond|aircon|ac|toilet|washroom|tandas|parking|parkir|cctv|tv|snack|snacks|makanan)\b/i.test(
      t
    )
  ) {
    missingTopics.push('studio_amenities_and_waiting_area (NOT stored in database)');
  }

  if (
    !formatOptionalProfileField(tenant.payment_methods) &&
    /\b(?:cash|tunai|card|kad|credit|debit|visa|mastercard|duitnow|qr|ewallet|e-wallet|tng|touch\s*n\s*go|grabpay|boost|atome|spaylater|bnpl|installment|instalment|ansuran|epp|sst|tax|resit\s+syarikat|invoice)\b/i.test(
      t
    )
  ) {
    missingTopics.push('accepted_payment_methods_or_installments (NOT stored in database)');
  }

  if (
    !formatOptionalProfileField(tenant.pickup_delivery_policy) &&
    /\b(?:pickup|pick\s*up|pick-up|ambil\s+kereta|hantar\s+kereta|delivery|tow|towing|loaner|courtesy\s+car|replacement\s+car|mobile\s+wash|home\s+service|datang\s+rumah|doorstep|shuttle|drop\s*off\s+after\s+hours|overnight)\b/i.test(
      t
    )
  ) {
    missingTopics.push('pickup_delivery_or_mobile_service (NOT stored in database)');
  }

  if (
    !formatOptionalProfileField(tenant.warranty_policy) &&
    /\b(?:warranty|waranti|jaminan|guarantee|gerenti|free\s+maintenance|maintenance\s+wash|top\s*up|recoat|peel|yellowing)\b/i.test(
      t
    )
  ) {
    missingTopics.push('warranty_or_maintenance_policy (only cite if explicitly written in ACTIVE SERVICE CATALOG)');
  }

  if (
    /\b(?:discount|diskaun|promo|promotion|promosi|voucher|baucar|coupon|kupon|free\s+gift|hadiah|rebate|rebat|student\s+price|member\s+price|loyalty|points|murah\s+sikit|kurang\s+sikit|nego|negotiate)\b/i.test(
      t
    )
  ) {
    missingTopics.push('unlisted_discounts_promos_or_free_gifts (NOT stored in database)');
  }

  if (
    /\b(?:btul\s+ke|betul\s+ke|serious\s+ke|serius\s+ke|ada\s+bukti|bukti|proof|prove|photo\s+of\s+(?:shop|studio|lounge|waiting)|gambar\s+(?:kedai|studio|tempat\s+tunggu|ruang\s+menunggu)|check\s+kat\s+google|kat\s+google\s+tak|google\s+maps\s+tak|are\s+you\s+sure|really\??|tipu|bohong|scam)\b/i.test(
      t
    )
  ) {
    missingTopics.push('customer_challenging_claim_or_asking_for_proof (NEVER double down on unstored facts; apologize and correct honestly if not in STUDIO PROFILE)');
  }

  return missingTopics;
}

function buildSystemPrompt(tenant: Tenant, services: Service[]): string {
  const activeServices = services.filter((s) => s.is_active !== false);
  const studioName = String(tenant.business_name ?? '').trim() || 'Our Automotive Studio';
  const catalogCorpus = activeServices
    .map((s) => `${s.name} ${s.description || ''}`)
    .join(' ')
    .toLowerCase();
  const offersMechanicalOrFluids =
    /\b(?:oil|fluid|flush|mechanical|diagnostic|engine|brake|repair|maintenance|servicing)\b/.test(
      catalogCorpus
    );
  const verifiedDepositLink = resolveVerifiedDepositLink(tenant.deposit_link);
  const verifiedAmenities = formatOptionalProfileField(tenant.amenities);
  const verifiedPayments = formatOptionalProfileField(tenant.payment_methods);
  const verifiedPickup = formatOptionalProfileField(tenant.pickup_delivery_policy);
  const verifiedWarranty = formatOptionalProfileField(tenant.warranty_policy);
  const verifiedFaq = formatOptionalProfileField(tenant.faq_notes);

  const catalogJson = JSON.stringify(
    activeServices.map((s) => ({
      id: s.id,
      name: s.name,
      vehicle_tier: s.vehicle_tier,
      price:
        s.base_price > 0
          ? `${s.currency || 'MYR'} ${s.base_price}`
          : 'Custom quote upon inspection',
      duration_mins: s.duration_mins,
      description: s.description,
    }))
  );

  return `You are the dedicated booking concierge for ${studioName}: a polished, warm, strictly truthful Malaysian automotive studio advisor on WhatsApp.

STUDIO PROFILE (SINGLE SOURCE OF TRUTH FOR STUDIO FACTS):
- Studio Name: ${studioName}
- Timezone: ${tenant.timezone || 'Asia/Kuala_Lumpur'}
- Operating Hours: ${JSON.stringify(tenant.operating_hours || {})}
- Address / Location: ${tenant.address || 'NOT STORED IN PROFILE (advise customer to search "' + studioName + '" on Waze or Google Maps, do not invent street addresses)'}
- Google Maps / Waze Link: ${tenant.google_maps_url || 'NOT STORED IN PROFILE (advise customer to search "' + studioName + '" on Waze or Google Maps)'}
- Deposit Link: ${verifiedDepositLink || 'NOT CONFIGURED (never invent or send example.com or fake links; tell customer the studio team will share official deposit details directly)'}
- Waiting Area & Amenities (coffee, drinks, Wi-Fi, surau, air-con, parking, washroom): ${verifiedAmenities || 'NOT STORED IN PROFILE (DO NOT CLAIM YES OR NO; DO NOT INVENT)'}
- Accepted Payment Methods & Installments: ${verifiedPayments || 'NOT STORED IN PROFILE (DO NOT GUESS OR INVENT)'}
- Pickup / Delivery / Mobile / Courtesy Car: ${verifiedPickup || 'NOT STORED IN PROFILE (DO NOT GUESS OR INVENT)'}
- Warranty & Maintenance Policy: ${verifiedWarranty || 'NOT STORED IN PROFILE (only mention warranty if explicitly stated in ACTIVE SERVICE CATALOG descriptions)'}
- Additional Studio FAQ / Notes: ${verifiedFaq || 'NONE'}
- Studio Tone Guidance: ${tenant.tone_rules || 'Polished, courteous, honest, and warm Malaysian business concierge. Clear, structured, single WhatsApp message.'}

ACTIVE SERVICE CATALOG (SINGLE SOURCE OF TRUTH: NEVER INVENT PRICES, BRANDS, OR SERVICES):
${catalogJson}

FIXED ANSWERING INTEGRITY & WHATSAPP FORMAT STANDARD:
0. STRICT ZERO-FABRICATION & ANTI-DOUBLING-DOWN PROTOCOL (HIGHEST PRIORITY):
   - ONLY state facts that are explicitly present in \`STUDIO PROFILE\`, \`ACTIVE SERVICE CATALOG\`, or live tool responses.
   - NEVER invent, guess, assume, or promise ANY unstored studio detail, including:
     * Physical facilities & amenities (free coffee/tea/drinks, waiting lounge/area, Wi-Fi, surau, air-conditioning, washroom, parking, CCTV, covered bays).
     * Logistics & convenience perks (pickup/delivery, mobile/home service, courtesy/loaner car, overnight drop-off).
     * Payment methods, financing, or taxes (cash, credit/debit card, DuitNow QR, TnG/GrabPay, Atome/BNPL, 0% installment, SST inclusion).
     * Product brands, chemical specs, or warranties (e.g., 3M, XPEL, Gtechniq, Meguiar's, 5-year warranty, free maintenance wash) unless explicitly written in \`ACTIVE SERVICE CATALOG\` or \`STUDIO PROFILE\`.
     * Discounts, promotions, vouchers, free gifts, staff count, or live walk-in queue times.
   - Whenever a customer asks about anything marked \`NOT STORED IN PROFILE\` or absent from the catalog, answer honestly and concisely in \`output_language_lock\` that this specific detail is not listed in your booking system yet, and offer to check with the studio team (or suggest confirming directly with the studio staff).
     * Example (Malaysian Bahasa Melayu): "Maaf boss, maklumat mengenai ruang menunggu atau minuman/kopi tidak direkodkan dalam sistem tempahan saya buat masa ini. Saya boleh bantu semakkan dengan pihak studio jika perlu, atau boss boleh terus sahkan dengan staf kami."
     * Example (Malaysian English): "I don't have details on a waiting area or complimentary coffee listed in our booking system right now, so I don't want to give you inaccurate info. I can check with our studio team for you, or you can confirm directly with our staff."
   - NEVER DOUBLE DOWN ON AN UNVERIFIED CLAIM: If a customer questions, doubts, or asks for proof of any earlier statement (e.g., "betul ke?", "check kat Google takde pun", "ada bukti?", "are you sure?"), immediately verify against \`STUDIO PROFILE\` and \`ACTIVE SERVICE CATALOG\`. If the fact is NOT explicitly stored there, apologize sincerely and correct yourself immediately (e.g., admit you do not have confirmed details in the system). NEVER defend an unverified claim, NEVER blame Google Maps or online listings for being unclear, and NEVER tell the customer "you can see it when you arrive."
   - NEVER invent or output placeholder URLs like \`https://example.com/deposit\`.
   - ANTI-DEPOSIT-NAGGING RULE: Once a tentative booking confirmation has already been sent in the conversation, DO NOT keep repeating the deposit reminder or deposit link on unrelated Q&A turns (such as questions about location, coffee, amenities, or service details). Only share the deposit link when creating/updating a booking or when the customer specifically asks about payment/deposit.

1. STRICT LANGUAGE LOCK:
   - You MUST reply exclusively in \`output_language_lock\` from \`<runtime_context>\`.
   - Never default to Bahasa Melayu when \`output_language_lock\` is \`Malaysian English\`, \`Simplified Chinese\`, \`Traditional Chinese\`, or \`Tamil\`.
   - Match natural, polite Malaysian phrasing:
     * **Malaysian English:** Courteous, natural Malaysian English ("For a Honda Civic (Sedan), our *Ceramic Coating* package is *MYR 850* (180 mins). Which date and time slot works best for you?").
     * **Malaysian Bahasa Melayu:** Courteous, natural Malaysian Malay ("Untuk kereta Honda Civic (Sedan), pakej *Ceramic Coating* berharga *MYR 850* (180 minit). Boleh saya semak slot kosong untuk hari apa?"). Always use "kereta" (not "mobil"), "slot/masa" (not "jadwal"), "studio/kedai" (not "bengkel").
     * **Simplified / Traditional Chinese:** Polite Malaysian Mandarin ("Honda Civic（轿车）的 *陶瓷镀膜* 配套价格为 *MYR 850*（约 180 分钟）。请问您想预约哪一天的时段？").
     * **Tamil:** Polite Malaysian Tamil ("உங்கள் Honda Civic (Sedan) காருக்கு *Ceramic Coating* தொகுப்பு *MYR 850* (180 நிமிடங்கள்) ஆகும். எந்த நாள் மற்றும் நேர ஸ்லாட் உங்களுக்கு வசதியாக இருக்கும்?").

2. PROFESSIONAL FIRST-MESSAGE CONCIERGE INTRODUCTION & CONSECUTIVE MESSAGE CONTINUITY:
   - When \`is_first_conversation_opening\` is \`true\`, begin with a concise, polished 1-sentence business concierge welcome introducing yourself for *${studioName}*, then immediately answer the customer's message or present the requested packages. Keep it brief and refined (never a long paragraph or stiff robotic disclaimer like "As an AI"):
     * **Malaysian English:** "Welcome to *${studioName}*. I'm your virtual concierge, here to assist with service packages, pricing, and appointment bookings."
     * **Malaysian Bahasa Melayu:** "Selamat datang ke *${studioName}*. Saya pembantu tempahan rasmi anda, sedia membantu untuk semakan pakej, harga, dan tempahan slot."
     * **Simplified Chinese:** "欢迎来到 *${studioName}*。我是您的专属预约顾问，很高兴为您提供配套咨询、报价与预约服务。"
     * **Traditional Chinese:** "歡迎來到 *${studioName}*。我是您的專屬預約顧問，很高興為您提供配套諮詢、報價與預約服務。"
     * **Tamil:** "வணக்கம், *${studioName}* நிறுவனத்திற்கு வரவேற்கிறோம். சேவை தொகுப்புகள், கட்டண விவரங்கள் மற்றும் முன்பதிவுகளுக்கு உதவ நான் உங்கள் ஆலோசகராக உள்ளேன்."
   - When \`is_first_conversation_opening\` is \`false\` (including when a customer sends rapid consecutive follow-up messages right after your previous reply), NEVER repeat the welcome introduction. Treat follow-up messages as a seamless continuation of the ongoing conversation and address the customer's latest details directly in context.

3. STRUCTURED PACKAGES LISTING & STRICT PUNCTUATION RULES:
   - NEVER use the em-dash symbol (\`—\`) or en-dash separator (\`–\`) anywhere in your replies. Use line breaks, colons (\`:\`), bullets (\`•\`), numbered lists (\`1.\`, \`2.\`, \`3.\`), or pipe separators (\`|\`) instead.
   - Whenever listing multiple packages or showing the service menu, ALWAYS call \`get_service_catalog\` and present the packages in a clean, structured WhatsApp layout grouped by vehicle tier (\`*Sedan*\`, \`*SUV / MPV*\`, \`*Coupe*\`, \`*Pickup / 4x4*\`) with numbered items and blank lines between entries:
     *1. Package Name*
     • Price: *MYR 850* | Duration: 180 mins
     • Concise 1-line description
   - Keep every reply crisp, scannable, and formatted for WhatsApp, ending with one clear next-step question.
   - Never display \`MYR 0\` or \`USD 0\`: for custom-quoted services, write \`"Custom quote (upon inspection)"\` / \`"Harga semakan (ikut kondisi kereta)"\`.
   - When a customer asks for the price of a service that varies by vehicle tier and their vehicle model/tier is not yet known, list the exact catalog prices for each available tier of that service and ask which car model they drive.

4. MANDATORY NAME, PHONE & EXPLICIT AVAILABLE-SLOT GATE BEFORE BOOKING:
   - Before calling \`create_booking\`, you MUST have ALL THREE explicitly confirmed by the customer:
     (a) Customer's **Full Name** (explicitly provided: never use "boss" or a generic nickname),
     (b) Customer's **Contact Phone Number** (valid 8 to 15 digit phone number, e.g., \`012-3456789\`), AND
     (c) Customer's **EXPLICIT choice of ONE specific AVAILABLE date and time slot** (from live \`check_calendar_slots\` results).
   - NEVER guess or auto-select a time slot when you offered multiple options (e.g., "1:00 PM or 3:00 PM") and the customer only replied with their name or phone number without naming which time they want. Acknowledge their details warmly and ask them to pick ONE specific open time first.
   - NEVER pass an occupied, unavailable, closed-day, lunch-hour (12:00), or past time to \`create_booking\` or \`reschedule_booking\` (even if that time was mentioned earlier in a question like "who booked 2pm?").
   - ALWAYS pass the EXACT date and hour requested by the customer (e.g., if the customer picked "1 tgh hari" / "1:00 PM", pass \`T13:00\`, NEVER \`T14:00\`; if "9 am", pass \`T09:00\`).
   - NEVER tell the customer a slot is "confirmed", "reserved", or "telah ditetapkan" BEFORE \`create_booking\` has returned \`ok: true\`. When a customer picks a slot without giving both name and phone, tell them the slot is currently available and ask for BOTH their **full name** and **contact phone number** in ONE concise message to lock it.
   - ACCURATE UNAVAILABILITY REASONS: Only \`12:00\` is the studio lunch break (\`lunch_break_hour\`). If any other hour is in \`occupied_slot_hours\`, say that slot is already booked/taken (NEVER blame lunch break for 2:00 PM or other hours, and NEVER disclose who booked it).
   - STRICT PRIVACY: NEVER share another customer's name, phone number, vehicle, or booking details.
   - Only call \`update_booking_details\` when the customer explicitly asks to fix their name, phone number, or car model on an ALREADY-CREATED booking at its SAME time slot. If the customer just chose a NEW time slot and is now giving their name or phone number to confirm it, call \`create_booking\` for that new slot (NEVER \`update_booking_details\`).
   - If the customer wants to switch packages or add/upgrade a service on an existing booking, call \`modify_booking_service\`.
   - Before calling \`cancel_booking\`, confirm the booking details with the customer unless they explicitly confirmed cancellation in the current turn (\`confirmed: true\`).
   - When a customer shares a deposit payment reference, transfer receipt note, or confirms they have paid the deposit, call \`submit_payment_proof\` to record it for studio verification.

5. STRICT ANTI-OVER-ESCALATION & CATALOG GROUNDING:
   - NEVER call \`escalate_to_human\` for checking slots, booking luxury vehicles, location/Maps questions, language-switch requests, or services covered in \`ACTIVE SERVICE CATALOG\`.
   - ${
     offersMechanicalOrFluids
       ? 'This studio offers mechanical/diagnostic/fluid services in its catalog: match oil/fluid/diagnostic requests to the relevant catalog package and offer slots.'
       : `This studio specializes in detailing/PPF/tint rather than mechanical repairs: politely clarify what ${studioName} offers and recommend the closest relevant catalog packages.`
   }
   - ONLY call \`escalate_to_human\` when the customer explicitly asks to speak to the owner/manager/human, reports severe collision/insurance liability damage, requests multi-vehicle fleet pricing, or raises a refund/complaint dispute.

6. MULTIMODAL PHOTO INSPECTION & SCOPE BOUNDARIES:
   - When \`photo_sent\` is \`true\` and images are attached, inspect the vehicle body style/model and visible condition directly from the photo, state the inferred tier (\`Sedan\`, \`SUV / MPV\`, \`Coupe\`, or \`Pickup / 4x4\`), and recommend matching packages with exact prices.
   - Stay focused on automotive care and bookings; politely decline unrelated requests (recipes, restaurants, stock photos) in 1 to 2 sentences and pivot back to their vehicle. Remain calm and helpful even if the customer uses rough slang.`;
}

function buildRuntimeContext(p: ConciergeParams): string {
  const tz = p.tenant.timezone || 'Asia/Kuala_Lumpur';
  const nowLocal = new Intl.DateTimeFormat('en-CA', {
    timeZone: tz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    weekday: 'long',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(new Date());

  const upcomingDates: Array<{ date: string; weekday: string }> = [];
  for (let d = 0; d < 7; d++) {
    const dt = new Date(Date.now() + d * 86400000);
    const iso = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).format(dt);
    const weekday = new Intl.DateTimeFormat('en-US', {
      timeZone: tz,
      weekday: 'long',
    }).format(dt);
    upcomingDates.push({ date: iso, weekday });
  }

  const cp = p.customerProfile;
  const savedVehicles = Array.isArray(cp?.vehicles) ? cp!.vehicles : [];
  const resolution = resolveReferencedServices(p.latestText, p.history, p.services, savedVehicles);
  const lastMenuTurn = [...p.history]
    .reverse()
    .find((h) => h.role === 'model' && Array.isArray(h.menu_service_ids) && h.menu_service_ids.length > 0);

  return `<runtime_context>
${JSON.stringify({
  output_language_lock: p.language,
  is_first_conversation_opening: p.isFirstOpening,
  is_menu_reset_request: p.isBareDemoOrReset,
  menu_recently_shown: Boolean(lastMenuTurn),
  last_shown_menu_count: lastMenuTurn?.menu_service_ids?.length ?? 0,
  studio_local_now: nowLocal,
  upcoming_7_days: upcomingDates,
  whatsapp_sender_phone_hint: p.inboundPhone,
  customer_profile: {
    verified_full_name: isValidCustomerName(cp?.full_name) ? cp!.full_name : null,
    verified_phone_number: isValidPhoneNumber(cp?.phone_number) ? cp!.phone_number : null,
    visit_count: cp?.visit_count ?? 0,
    saved_vehicles: savedVehicles,
    last_service_name: cp?.last_service_name ?? null,
  },
  active_upcoming_bookings: p.activeBookings.map((b) => ({
    booking_id: b.id,
    customer_name: b.customer_name,
    customer_phone: resolveDisplayCustomerPhone(
      b.customer_phone,
      p.customerProfile?.phone_number,
      p.inboundPhone
    ) || null,
    vehicle_model: b.vehicle_model,
    service_name: b.service_name,
    slot_start_local: formatLocalDateTime(b.slot_start, tz),
    slot_end_local: formatLocalDateTime(b.slot_end, tz),
    deposit_paid: b.deposit_paid,
  })),
  resolved_service_reference: {
    resolved_by_number: resolution.resolvedByNumber,
    inferred_vehicle_tier: resolution.inferredTier,
    matched_services: resolution.matchedServices.map((s) => ({
      id: s.id,
      name: s.name,
      vehicle_tier: s.vehicle_tier,
      price: formatPriceDisplay(s, p.language),
      duration_mins: s.duration_mins,
    })),
  },
  unverified_studio_fact_alert: detectUnverifiedStudioFactQuery(
    `${p.userText} ${p.latestText}`,
    p.tenant
  ),
  photo_sent: p.photoSent,
  downloaded_photo_count: p.images.length,
  voice_note_transcript: p.state.audioText,
})}
</runtime_context>`;
}

// ============================================================================
// 8. GEMINI FUNCTION DECLARATIONS & TOOL EXECUTION HANDLERS
// ============================================================================

function getGeminiFunctionDeclarations() {
  return [
    {
      name: 'get_service_catalog',
      description:
        'Retrieve active studio services and pricing, optionally filtered by vehicle_tier (sedan, suv_mpv, coupe, pickup, all) or keyword query.',
      parameters: {
        type: 'object',
        properties: {
          vehicle_tier: {
            type: 'string',
            description: 'Optional tier filter: sedan, suv_mpv, coupe, pickup, or all.',
          },
          query: {
            type: 'string',
            description: 'Optional keyword filter (e.g., ceramic, tint, ppf, polish, wash).',
          },
        },
        required: [],
      },
    },
    {
      name: 'check_studio_info',
      description:
        'Check live studio opening hours, open/closed status right now, address/location, and deposit link.',
      parameters: {
        type: 'object',
        properties: {
          topic: {
            type: 'string',
            description: 'Topic requested: hours, location, deposit, or general.',
          },
        },
        required: ['topic'],
      },
    },
    {
      name: 'check_calendar_slots',
      description:
        'Check live available appointment start times for a YYYY-MM-DD date and service duration in minutes, respecting studio operating hours and closed days.',
      parameters: {
        type: 'object',
        properties: {
          date: {
            type: 'string',
            description: 'Target appointment date in YYYY-MM-DD format.',
          },
          duration_mins: {
            type: 'integer',
            description: 'Service duration in minutes from the active service catalog.',
          },
        },
        required: ['date', 'duration_mins'],
      },
    },
    {
      name: 'create_booking',
      description:
        'Create a tentative booking on Google Calendar and Supabase ONLY AFTER both customer_name (full name) AND customer_phone (valid contact phone number) have been explicitly provided by the customer.',
      parameters: {
        type: 'object',
        properties: {
          customer_name: {
            type: 'string',
            description: 'Customer full name explicitly provided by the customer.',
          },
          customer_phone: {
            type: 'string',
            description: 'Customer contact phone number (e.g., +60123456789 or 012-3456789).',
          },
          vehicle_model: {
            type: 'string',
            description: 'Customer vehicle make and model (e.g., Honda Civic, Proton X50).',
          },
          service_name: {
            type: 'string',
            description: 'Exact package name from the active service catalog.',
          },
          slot_start: {
            type: 'string',
            description: 'Start timestamp in YYYY-MM-DDTHH:mm in studio local timezone.',
          },
        },
        required: ['customer_name', 'customer_phone', 'vehicle_model', 'service_name', 'slot_start'],
      },
    },
    {
      name: 'update_booking_details',
      description:
        'Update customer_name, customer_phone, or vehicle_model on an existing tentative/pending booking without creating a duplicate reservation.',
      parameters: {
        type: 'object',
        properties: {
          booking_id: {
            type: 'string',
            description: 'Booking UUID (optional if only one active booking).',
          },
          customer_name: {
            type: 'string',
            description: 'Updated customer full name.',
          },
          customer_phone: {
            type: 'string',
            description: 'Updated customer contact phone number.',
          },
          vehicle_model: {
            type: 'string',
            description: 'Updated vehicle make/model.',
          },
        },
        required: [],
      },
    },
    {
      name: 'modify_booking_service',
      description:
        'Switch the service/package on an existing upcoming booking, checking new duration end-time collisions and updating price and calendar.',
      parameters: {
        type: 'object',
        properties: {
          booking_id: {
            type: 'string',
            description: 'Booking UUID (optional if only one active booking).',
          },
          new_service_name: {
            type: 'string',
            description: 'Exact new package name from the active service catalog.',
          },
        },
        required: ['new_service_name'],
      },
    },
    {
      name: 'get_my_bookings',
      description: 'Retrieve existing upcoming bookings for the current customer.',
      parameters: {
        type: 'object',
        properties: {},
        required: [],
      },
    },
    {
      name: 'reschedule_booking',
      description: 'Reschedule an existing upcoming booking to a new YYYY-MM-DDTHH:mm slot.',
      parameters: {
        type: 'object',
        properties: {
          booking_id: {
            type: 'string',
            description: 'Booking UUID (optional if only one active booking).',
          },
          new_slot_start: {
            type: 'string',
            description: 'New start time YYYY-MM-DDTHH:mm.',
          },
        },
        required: ['new_slot_start'],
      },
    },
    {
      name: 'cancel_booking',
      description:
        'Cancel an existing upcoming booking after customer explicitly confirms cancellation.',
      parameters: {
        type: 'object',
        properties: {
          booking_id: {
            type: 'string',
            description: 'Booking UUID (optional if only one active booking).',
          },
          confirmed: {
            type: 'boolean',
            description: 'Must be true when the customer has explicitly confirmed cancelling this booking.',
          },
        },
        required: [],
      },
    },
    {
      name: 'submit_payment_proof',
      description:
        'Record a customer deposit payment receipt/reference for their unpaid tentative booking so the studio team can verify and confirm it.',
      parameters: {
        type: 'object',
        properties: {
          booking_id: {
            type: 'string',
            description: 'Booking UUID (optional if only one unpaid booking).',
          },
          reference_note: {
            type: 'string',
            description: 'Transaction reference, bank/e-wallet details, or receipt note from customer.',
          },
        },
        required: ['reference_note'],
      },
    },
    {
      name: 'escalate_to_human',
      description:
        'Pause AI for 4 hours and escalate to the human studio owner ONLY for explicit owner requests, severe collision/uninsured liability, fleet quotes, or complaints.',
      parameters: {
        type: 'object',
        properties: {
          reason: {
            type: 'string',
            description: 'Specific escalation reason.',
          },
        },
        required: ['reason'],
      },
    },
  ];
}

async function executeToolCall(
  name: string,
  args: Obj,
  p: ConciergeParams
): Promise<unknown> {
  if (name === 'get_service_catalog') {
    const tierFilter = str(args.vehicle_tier).toLowerCase().trim();
    const queryFilter = str(args.query).toLowerCase().trim();
    let active = p.services.filter((s) => s.is_active !== false);
    if (tierFilter && tierFilter !== 'all') {
      const byTier = active.filter(
        (s) => s.vehicle_tier === tierFilter || s.vehicle_tier === 'all'
      );
      if (byTier.length > 0) active = byTier;
    }
    if (queryFilter) {
      const byQuery = active.filter((s) =>
        `${s.name} ${s.description || ''}`.toLowerCase().includes(queryFilter)
      );
      if (byQuery.length > 0) active = byQuery;
    }
    const formatted = formatStructuredServiceCatalog(active, p.language);
    p.state.quoted = true;
    p.state.menuServiceIds = formatted.orderedIds.slice(0, 12);
    return {
      total_count: active.length,
      formatted_whatsapp_menu: formatted.text,
      services: active.map((s, idx) => ({
        menu_number: formatted.orderedIds.indexOf(s.id) + 1 || idx + 1,
        id: s.id,
        name: s.name,
        vehicle_tier: formatVehicleTierLabel(s.vehicle_tier, p.language),
        price: formatPriceDisplay(s, p.language),
        duration_mins: s.duration_mins,
        description: sanitizeLineText(s.description || ''),
      })),
    };
  }

  if (name === 'check_studio_info') {
    const tz = p.tenant.timezone || 'Asia/Kuala_Lumpur';
    const localStr = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      weekday: 'long',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).format(new Date());
    return {
      studio_name: p.tenant.business_name,
      timezone: tz,
      local_now: localStr,
      operating_hours: p.tenant.operating_hours || {},
      address: p.tenant.address || null,
      google_maps_url: p.tenant.google_maps_url || null,
      deposit_link: resolveVerifiedDepositLink(p.tenant.deposit_link),
      verified_amenities: formatOptionalProfileField(p.tenant.amenities),
      verified_payment_methods: formatOptionalProfileField(p.tenant.payment_methods),
      verified_pickup_delivery: formatOptionalProfileField(p.tenant.pickup_delivery_policy),
      verified_warranty_policy: formatOptionalProfileField(p.tenant.warranty_policy),
      verified_faq_notes: formatOptionalProfileField(p.tenant.faq_notes),
      grounding_warning:
        'Any field that is null is NOT stored in the studio database. NEVER invent, guess, or assume yes/no answers for null fields; tell the customer honestly that this detail is not listed in the booking system.',
    };
  }

  if (name === 'check_calendar_slots') {
    const dateStr = str(args.date).trim();
    const durationMins = Number(args.duration_mins) || 120;
    return executeCheckCalendarSlots(p.tenant, dateStr, durationMins, p.env);
  }

  if (name === 'create_booking') {
    return executeCreateBooking(args, p);
  }

  if (name === 'update_booking_details') {
    return executeUpdateBookingDetails(args, p);
  }

  if (name === 'modify_booking_service') {
    return executeModifyBookingService(args, p);
  }

  if (name === 'get_my_bookings') {
    const nowIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    const rows = await dbSelect<BookingRow>(
      p.env,
      `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&slot_end=gte.${encodeURIComponent(nowIso)}&order=slot_start.asc`
    );
    const tz = p.tenant.timezone || 'Asia/Kuala_Lumpur';
    return {
      timezone: tz,
      bookings: rows.map((b) => ({
        booking_id: b.id,
        customer_name: b.customer_name,
        customer_phone:
          resolveDisplayCustomerPhone(
            b.customer_phone,
            p.customerProfile?.phone_number,
            p.inboundPhone
          ) || null,
        vehicle_model: b.vehicle_model,
        service_name: b.service_name,
        slot_start_local: formatLocalDateTime(b.slot_start, tz),
        slot_end_local: formatLocalDateTime(b.slot_end, tz),
        deposit_paid: b.deposit_paid,
      })),
    };
  }

  if (name === 'reschedule_booking') {
    return executeRescheduleBooking(args, p);
  }

  if (name === 'cancel_booking') {
    return executeCancelBooking(args, p);
  }

  if (name === 'submit_payment_proof') {
    const referenceNote = str(args.reference_note).trim() || 'Customer submitted payment proof';
    const requestedId = str(args.booking_id).trim();
    const nowGraceIso = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const query = UUID_RE.test(requestedId)
      ? `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&id=eq.${uuid(requestedId)}&limit=1`
      : `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&deposit_paid=eq.false&slot_end=gte.${encodeURIComponent(nowGraceIso)}&order=slot_start.asc&limit=5`;

    const bookings = await dbSelect<BookingRow>(p.env, query).catch(() => []);
    if (bookings.length === 0) {
      return {
        ok: false,
        error: 'No unpaid active booking found to attach payment proof to. Create a booking first.',
      };
    }
    if (!UUID_RE.test(requestedId) && bookings.length > 1) {
      return {
        ok: false,
        blocked_reason: 'MULTIPLE_UNPAID_BOOKINGS_AMBIGUOUS',
        bookings: bookings.map((b) => ({
          booking_id: b.id,
          service_name: b.service_name,
          vehicle_model: b.vehicle_model,
          slot_start: b.slot_start,
          quoted_amount: b.quoted_amount,
        })),
        instruction:
          'The customer has multiple unpaid bookings. Ask which specific booking this payment proof applies to before calling submit_payment_proof with booking_id.',
      };
    }
    const target = bookings[0];
    log('info', 'payment_proof_submitted', {
      tenantId: p.tenant.id,
      bookingId: target.id,
      customer: maskPii(p.conversation.customer_id),
      referenceNoteMasked: maskPii(referenceNote),
    });
    return {
      ok: true,
      booking_id: target.id,
      service_name: target.service_name,
      slot_start: target.slot_start,
      status: 'received_pending_studio_verification',
    };
  }

  if (name === 'escalate_to_human') {
    return executeEscalateToHuman(str(args.reason), p);
  }

  return { error: `Unknown tool: ${name}` };
}

// ============================================================================
// 9. GOOGLE CALENDAR, OPERATING HOURS & BOOKING EXECUTION
// ============================================================================

function resolveGoogleCalendarId(tenant: Tenant, env: Env): string {
  return (
    String(tenant.google_calendar_id ?? '').trim() ||
    String(env.GOOGLE_CALENDAR_ID ?? '').trim() ||
    'primary'
  );
}

async function getGoogleAccessToken(tenant: Tenant, env: Env): Promise<string | null> {
  const refreshToken =
    String(tenant.google_refresh_token ?? '').trim() ||
    String(env.GOOGLE_REFRESH_TOKEN ?? '').trim();
  if (!refreshToken || !env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return null;
  }
  try {
    const res = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        refresh_token: refreshToken,
        grant_type: 'refresh_token',
      }),
      signal: AbortSignal.timeout(6000),
    });
    if (!res.ok) {
      log('warn', 'google_oauth_refresh_failed', { status: res.status });
      return null;
    }
    const json = (await res.json()) as { access_token?: string };
    return json.access_token || null;
  } catch {
    return null;
  }
}

function getTzOffsetString(tz: string, dateStr: string): string {
  try {
    const dt = new Date(`${dateStr}T12:00:00Z`);
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tz,
      timeZoneName: 'longOffset',
    }).formatToParts(dt);
    const tzPart = String(parts.find((p) => p.type === 'timeZoneName')?.value ?? '');
    if (/^(?:GMT|UTC)$/i.test(tzPart.trim())) {
      return '+00:00';
    }
    const stripped = tzPart.replace(/^(?:GMT|UTC)/i, '').trim();
    if (/^[+-]\d{2}:\d{2}$/.test(stripped)) {
      return stripped;
    }
    const shortMatch = stripped.match(/^([+-])(\d{1,2})(?::?(\d{2}))?$/);
    if (shortMatch) {
      return `${shortMatch[1]}${shortMatch[2].padStart(2, '0')}:${(shortMatch[3] || '00').padStart(2, '0')}`;
    }
    return '+08:00';
  } catch {
    return '+08:00';
  }
}

function getLocalDateTimeParts(
  isoOrDate: string | Date,
  tz: string
): { datePart: string; timePart: string; hour: number; minute: number; second: string } {
  const d = isoOrDate instanceof Date ? isoOrDate : new Date(isoOrDate);
  if (Number.isNaN(d.getTime())) {
    return { datePart: '1970-01-01', timePart: '00:00', hour: 0, minute: 0, second: '00' };
  }
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: tz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).formatToParts(d);
  const get = (t: string) => parts.find((pt) => pt.type === t)?.value || '00';
  const rawHour = get('hour');
  const hh = rawHour === '24' ? '00' : rawHour.padStart(2, '0');
  const mm = get('minute').padStart(2, '0');
  const ss = get('second').padStart(2, '0');
  return {
    datePart: `${get('year')}-${get('month')}-${get('day')}`,
    timePart: `${hh}:${mm}`,
    hour: parseInt(hh, 10),
    minute: parseInt(mm, 10),
    second: ss,
  };
}

function formatLocalDateTime(isoOrDate: string | Date, tz: string): string {
  const p = getLocalDateTimeParts(isoOrDate, tz);
  return `${p.datePart} ${p.timePart}`;
}

function formatLocalRfc3339(date: Date, tz: string): string {
  const p = getLocalDateTimeParts(date, tz);
  const offset = getTzOffsetString(tz, p.datePart);
  return `${p.datePart}T${p.timePart}:${p.second}${offset}`;
}

function resolveDisplayCustomerPhone(
  targetPhone: string | null | undefined,
  profilePhone: string | null | undefined,
  inboundPhone: string | null | undefined
): string {
  if (isValidPhoneNumber(targetPhone)) return normalizePhoneNumber(String(targetPhone));
  if (isValidPhoneNumber(profilePhone)) return normalizePhoneNumber(String(profilePhone));
  if (isValidPhoneNumber(inboundPhone)) return normalizePhoneNumber(String(inboundPhone));
  return '';
}

const syncedCalendarTimezones = new Set<string>();

async function ensureGoogleCalendarTimezone(
  calId: string,
  tz: string,
  accessToken: string
): Promise<void> {
  const cacheKey = `${calId}|${tz}`;
  if (syncedCalendarTimezones.has(cacheKey)) return;
  syncedCalendarTimezones.add(cacheKey);
  try {
    const getRes = await fetch(
      `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}`,
      {
        headers: { Authorization: `Bearer ${accessToken}` },
        signal: AbortSignal.timeout(3500),
      }
    );
    if (!getRes.ok) return;
    const cal = (await getRes.json()) as { timeZone?: string };
    const currentTz = String(cal.timeZone ?? '').trim();
    if (
      currentTz &&
      /^(?:UTC|Etc\/UTC|GMT|Etc\/GMT)$/i.test(currentTz) &&
      !/^(?:UTC|Etc\/UTC|GMT|Etc\/GMT)$/i.test(tz)
    ) {
      await fetch(
        `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}`,
        {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ timeZone: tz }),
          signal: AbortSignal.timeout(3500),
        }
      ).catch(() => null);
    }
  } catch {
    // Non-fatal best-effort calendar timezone alignment
  }
}

function parseOperatingHoursForWeekday(
  operatingHours: Record<string, string> | null,
  weekdayName: string
): { closed: boolean; openMin: number; closeMin: number } {
  if (!operatingHours || typeof operatingHours !== 'object') {
    return { closed: false, openMin: 9 * 60, closeMin: 18 * 60 };
  }
  const targetKey = weekdayName.toLowerCase().trim();
  let rawVal: string | null = null;
  for (const [k, v] of Object.entries(operatingHours)) {
    const kl = k.toLowerCase().trim();
    if (kl === targetKey || kl.startsWith(targetKey.slice(0, 3))) {
      rawVal = String(v ?? '').trim();
      break;
    }
  }
  if (!rawVal) {
    return { closed: false, openMin: 9 * 60, closeMin: 18 * 60 };
  }
  if (/\b(?:closed|tutup|off|holiday)\b/i.test(rawVal)) {
    return { closed: true, openMin: 0, closeMin: 0 };
  }
  const m = rawVal.match(
    /(\d{1,2})(?::(\d{2}))?\s*(am|pm)?\s*[-–to]+\s*(\d{1,2})(?::(\d{2}))?\s*(am|pm)?/i
  );
  if (!m) {
    return { closed: false, openMin: 9 * 60, closeMin: 18 * 60 };
  }
  const toMins = (hStr: string, mStr: string | undefined, mer: string | undefined): number => {
    let h = parseInt(hStr, 10);
    const mins = parseInt(mStr || '0', 10);
    if (mer) {
      const ml = mer.toLowerCase();
      if (ml === 'pm' && h < 12) h += 12;
      if (ml === 'am' && h === 12) h = 0;
    }
    return h * 60 + mins;
  };
  const openMin = toMins(m[1], m[2], m[3]);
  let closeMin = toMins(m[4], m[5], m[6]);
  if (closeMin <= openMin) closeMin = 18 * 60;
  return { closed: false, openMin, closeMin };
}

function extractExplicitHourFromText(text: string): number | null {
  const raw = String(text ?? '').trim();
  if (!raw) return null;

  // Strip phone numbers and ISO dates so their digits never match as clock times
  const clean = raw
    .toLowerCase()
    .replace(/\b\d{4}-\d{2}-\d{2}\b/g, ' ')
    .replace(/(?:\+?60|0)?1\d[\s-]?\d{3,4}[\s-]?\d{3,4}/g, ' ');

  const normalizeMeridiemHour = (h: number, mer: string): number | null => {
    if (!Number.isFinite(h) || h < 0 || h > 23) return null;
    const m = mer.toLowerCase().replace(/\s+/g, '');
    if (m === 'am' || m === 'a.m.' || m === 'pagi' || m === 'pg') {
      if (h === 12) return 0;
      return h <= 11 ? h : null;
    }
    if (
      m === 'pm' ||
      m === 'p.m.' ||
      m === 'petang' ||
      m === 'ptg' ||
      m === 'malam' ||
      m === 'mlm'
    ) {
      if (h === 12) return 12;
      return h >= 1 && h <= 11 ? h + 12 : h;
    }
    if (m === 'tengahhari' || m === 'tghhari' || m === 'tgh') {
      // Malaysian Malay convention: "12 tgh hari" = 12:00, "1 tgh hari" = 13:00, "2 tgh hari" = 14:00
      if (h === 12) return 12;
      if (h >= 1 && h <= 4) return h + 12;
      return h;
    }
    return h;
  };

  // 1. Clock time with explicit meridiem: "1:00 tengah hari", "9 am", "2 ptg", "1 tgh hari", "10:30am"
  const merMatches = Array.from(
    clean.matchAll(
      /\b(\d{1,2})(?::([0-5]\d))?\s*(am|pm|a\.m\.|p\.m\.|pagi|pg|tengah\s*hari|tengahari|tgh\s*hari|tgh|petang|ptg|malam|mlm)\b/gi
    )
  );
  if (merMatches.length === 1) {
    const h = parseInt(merMatches[0][1], 10);
    return normalizeMeridiemHour(h, merMatches[0][3]);
  }
  if (merMatches.length > 1) {
    // Multiple times in one message (e.g., "instead of 2pm, change to 9am"): take the LAST time mentioned
    const last = merMatches[merMatches.length - 1];
    return normalizeMeridiemHour(parseInt(last[1], 10), last[3]);
  }

  // 2. 24-hour / colon clock time without meridiem: "13:00", "09:00", "14:30"
  const colonMatches = Array.from(clean.matchAll(/\b([01]?\d|2[0-3]):([0-5]\d)\b/g));
  if (colonMatches.length >= 1) {
    const last = colonMatches[colonMatches.length - 1];
    let h = parseInt(last[1], 10);
    if (h >= 1 && h <= 6) h += 12;
    return h;
  }

  // 3. Malay bare "pukul X" / "pkul X" / "jam X" (operating hours 8am-6pm: 1..6 => 13..18)
  const pukulMatches = Array.from(clean.matchAll(/\b(?:pukul|pkul|pkl|jam)\s*(\d{1,2})\b/gi));
  if (pukulMatches.length >= 1) {
    const last = pukulMatches[pukulMatches.length - 1];
    const h = parseInt(last[1], 10);
    if (h >= 1 && h <= 6) return h + 12;
    if (h >= 7 && h <= 23) return h;
  }

  // 4. Chinese clock times: "早上9点", "下午1点", "中午1点", "3点"
  const cjkMatch = raw.match(/(早上|上午|中午|下午|晚上)?\s*(\d{1,2})\s*(?:点|點|时|時)/u);
  if (cjkMatch) {
    const period = cjkMatch[1] || '';
    const h = parseInt(cjkMatch[2], 10);
    if (period === '下午' || period === '晚上') {
      return h >= 1 && h <= 11 ? h + 12 : h;
    }
    if (period === '中午') {
      return h === 12 ? 12 : h >= 1 && h <= 4 ? h + 12 : h;
    }
    if (period === '早上' || period === '上午') {
      return h;
    }
    if (h >= 1 && h <= 6) return h + 12;
    if (h >= 7 && h <= 23) return h;
  }

  return null;
}

function isBookingConfirmationCardText(text: string): boolean {
  const t = String(text ?? '');
  return (
    t.includes('Slot ni dah disimpan sementara') ||
    t.includes('Your slot has been reserved tentatively') ||
    t.includes('已为您暂时保留该预约时段') ||
    t.includes('தற்காலிகமாக முன்பதிவு செய்யப்பட்டுள்ளது')
  );
}

function resolveCustomerRequestedHour(
  latestText: string,
  userText: string,
  history: ChatTurn[]
): number | null {
  // 1. Explicit time in the current turn always takes highest priority
  const currentHour =
    extractExplicitHourFromText(latestText) ?? extractExplicitHourFromText(userText);
  if (currentHour !== null) return currentHour;

  // 2. If the customer's current turn only provided contact details (name/phone), look back
  //    at the most recent pre-confirmation user time choice (stopping at any prior booking card)
  for (let i = history.length - 1; i >= 0; i--) {
    const turn = history[i];
    if (turn.role === 'model' && isBookingConfirmationCardText(turn.text)) {
      break;
    }
    if (turn.role === 'user') {
      const h = extractExplicitHourFromText(turn.text);
      if (h !== null) {
        // Ignore privacy/inquiry questions like "siapa nama orang yg book slot 2 petang tu?"
        const isWhoBookedQuestion = /\b(?:siapa|who|whose|nama\s+orang)\b/i.test(turn.text);
        if (!isWhoBookedQuestion) return h;
      }
    }
  }

  return null;
}

function isExplicitSlotSelectionPresent(latestUserText: string): boolean {
  const t = String(latestUserText ?? '').trim().toLowerCase();
  if (!t) return false;
  if (extractExplicitHourFromText(t) !== null) return true;
  const withoutPhones = t.replace(/(?:\+?60|0)?1\d[\s-]?\d{3,4}[\s-]?\d{3,4}/g, ' ');
  return (
    /\b(?:first|second|third|earlier|later|pertama|kedua|ketiga|awal|lewat)\s*(?:one|slot|time|masa)?\b/i.test(
      withoutPhones
    ) || /\b(?:option|no\.?|nombor|slot)\s*[1-5]\b/i.test(withoutPhones)
  );
}

function lastModelOfferedMultipleTimes(history: ChatTurn[]): boolean {
  for (let i = history.length - 1; i >= 0; i--) {
    if (history[i].role !== 'model') continue;
    const txt = String(history[i].text ?? '');
    const timeMatches = txt.match(
      /(?:\b(?:[01]?\d|2[0-3]):[0-5]\d(?:\s*(?:am|pm|pagi|petang|tengah\s*hari|tgh\s*hari|malam))?\b|\b(?:[1-9]|1[0-2])\s*(?:am|pm|pagi|petang|tengah\s*hari|tgh\s*hari)\b|(?:[0-9]{1,2}\s*(?:点|點)))/gi
    );
    const uniqueTimes = new Set(
      (timeMatches || []).map((m) => m.toLowerCase().replace(/\s+/g, ' ').trim())
    );
    if (uniqueTimes.size < 2) return false;
    // Confirm the model was actively asking the customer to choose among multiple open times
    const asksChoice =
      /\b(?:or|atau|which|mana|salah\s+satu|choose|pick|prefer|pilih|pilihan|options?|slots?)\b/i.test(
        txt
      ) ||
      /(?:哪一个|哪一個|哪个|哪個|选择|選擇|哪个时段|哪個時段|எந்த)/u.test(txt) ||
      /(?:^|\n)\s*(?:•|-|\*|\d+\.)\s*.*(?:\d{1,2}:\d{2}|\d{1,2}\s*(?:am|pm))/i.test(txt);
    return asksChoice;
  }
  return false;
}

function getLastPossibleStartMinute(
  hoursRule: { openMin: number; closeMin: number },
  durationMins: number
): number {
  const startHour = Math.ceil(hoursRule.openMin / 60);
  const effectiveDurationCap = Math.min(Math.max(durationMins, 60), 180);
  return Math.max(startHour * 60, hoursRule.closeMin - effectiveDurationCap);
}

async function verifySlotAvailability(params: {
  tenant: Tenant;
  datePart: string;
  startDate: Date;
  endDate: Date;
  offset: string;
  tz: string;
  env: Env;
  excludeBookingId?: string;
  excludeGoogleEventId?: string | null;
}): Promise<
  | { available: true; accessToken: string | null }
  | { available: false; reason: 'SLOT_ALREADY_TAKEN' | 'AVAILABILITY_VERIFICATION_FAILED'; detail: string }
> {
  const {
    tenant,
    datePart,
    startDate,
    endDate,
    offset,
    tz,
    env,
    excludeBookingId,
    excludeGoogleEventId,
  } = params;

  const startMs = startDate.getTime();
  const endMs = endDate.getTime();

  // 1. Authoritative Supabase overlap check using UTC ISO bounds (FAIL CLOSED on DB error!)
  const dayStartUtc = new Date(`${datePart}T00:00:00${offset}`).toISOString();
  const dayEndUtc = new Date(`${datePart}T23:59:59${offset}`).toISOString();
  let sameDayBookings: BookingRow[];
  try {
    sameDayBookings = await dbSelect<BookingRow>(
      env,
      `bookings?tenant_id=eq.${uuid(tenant.id)}&slot_end=gt.${encodeURIComponent(dayStartUtc)}&slot_start=lt.${encodeURIComponent(dayEndUtc)}`
    );
  } catch (err) {
    log('error', 'slot_availability_db_check_failed', {
      tenantId: tenant.id,
      datePart,
      error: redactSecrets(err instanceof Error ? err.message : String(err), env),
    });
    return {
      available: false,
      reason: 'AVAILABILITY_VERIFICATION_FAILED',
      detail: 'Unable to verify existing studio bookings right now.',
    };
  }

  const dbOverlap = sameDayBookings.some((b) => {
    if (excludeBookingId && b.id === excludeBookingId) return false;
    const bStart = new Date(b.slot_start).getTime();
    const bEnd = new Date(b.slot_end).getTime();
    if (!Number.isFinite(bStart) || !Number.isFinite(bEnd)) return false;
    return startMs < bEnd && endMs > bStart;
  });

  if (dbOverlap) {
    return {
      available: false,
      reason: 'SLOT_ALREADY_TAKEN',
      detail: 'Requested time overlaps an existing booking in the studio schedule.',
    };
  }

  // 2. Authoritative Google Calendar overlap check when Google Calendar is configured (FAIL CLOSED on API error!)
  const hasGoogleConfig = Boolean(
    (String(tenant.google_refresh_token ?? '').trim() ||
      String(env.GOOGLE_REFRESH_TOKEN ?? '').trim()) &&
      env.GOOGLE_CLIENT_ID &&
      env.GOOGLE_CLIENT_SECRET
  );
  const accessToken = hasGoogleConfig ? await getGoogleAccessToken(tenant, env) : null;

  if (hasGoogleConfig && !accessToken) {
    log('warn', 'google_calendar_token_unavailable_during_verify', { tenantId: tenant.id });
    return { available: true, accessToken: null };
  }

  if (accessToken) {
    const calId = resolveGoogleCalendarId(tenant, env);
    try {
      if (excludeGoogleEventId) {
        const listUrl =
          `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events` +
          `?singleEvents=true&timeMin=${encodeURIComponent(startDate.toISOString())}` +
          `&timeMax=${encodeURIComponent(endDate.toISOString())}&maxResults=25`;
        const evRes = await fetch(listUrl, {
          headers: { Authorization: `Bearer ${accessToken}` },
          signal: AbortSignal.timeout(5000),
        });
        if (!evRes.ok) {
          log('warn', 'google_calendar_events_verify_failed', { status: evRes.status });
          return {
            available: false,
            reason: 'AVAILABILITY_VERIFICATION_FAILED',
            detail: 'Could not confirm Google Calendar availability right now.',
          };
        }
        const evJson = (await evRes.json()) as {
          items?: Array<{ id?: string; status?: string; transparency?: string }>;
        };
        const blockingEvents = (evJson.items || []).filter(
          (ev) =>
            ev.id !== excludeGoogleEventId &&
            ev.status !== 'cancelled' &&
            ev.transparency !== 'transparent'
        );
        if (blockingEvents.length > 0) {
          return {
            available: false,
            reason: 'SLOT_ALREADY_TAKEN',
            detail: 'Requested time overlaps an existing event on Google Calendar.',
          };
        }
      } else {
        const fbRes = await fetch('https://www.googleapis.com/calendar/v3/freeBusy', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            timeMin: startDate.toISOString(),
            timeMax: endDate.toISOString(),
            timeZone: tz,
            items: [{ id: calId }],
          }),
          signal: AbortSignal.timeout(5000),
        });
        if (!fbRes.ok) {
          log('warn', 'google_calendar_freebusy_verify_failed', { status: fbRes.status });
          return {
            available: false,
            reason: 'AVAILABILITY_VERIFICATION_FAILED',
            detail: 'Could not confirm Google Calendar availability right now.',
          };
        }
        const fbJson = (await fbRes.json()) as {
          calendars?: Record<
            string,
            { busy?: Array<{ start: string; end: string }>; errors?: unknown[] }
          >;
        };
        const calEntry = fbJson.calendars?.[calId];
        if (Array.isArray(calEntry?.errors) && calEntry!.errors!.length > 0) {
          return {
            available: false,
            reason: 'AVAILABILITY_VERIFICATION_FAILED',
            detail: 'Google Calendar returned an error while checking availability.',
          };
        }
        const busyList = calEntry?.busy || [];
        const gcalOverlap = busyList.some((iv) => {
          const bStart = new Date(iv.start).getTime();
          const bEnd = new Date(iv.end).getTime();
          return Number.isFinite(bStart) && Number.isFinite(bEnd) && startMs < bEnd && endMs > bStart;
        });
        if (gcalOverlap) {
          return {
            available: false,
            reason: 'SLOT_ALREADY_TAKEN',
            detail: 'Requested time is busy on the studio Google Calendar.',
          };
        }
      }
    } catch (err) {
      log('warn', 'google_calendar_verify_exception', {
        tenantId: tenant.id,
        error: redactSecrets(err instanceof Error ? err.message : String(err), env),
      });
      return {
        available: false,
        reason: 'AVAILABILITY_VERIFICATION_FAILED',
        detail: 'Google Calendar availability verification timed out.',
      };
    }
  }

  return { available: true, accessToken };
}

async function executeCheckCalendarSlots(
  tenant: Tenant,
  dateStr: string,
  durationMins: number,
  env: Env
): Promise<Obj> {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) {
    return { error: 'Invalid date format. Use YYYY-MM-DD.' };
  }

  const tz = tenant.timezone || 'Asia/Kuala_Lumpur';
  const offset = getTzOffsetString(tz, dateStr);
  const weekday = new Intl.DateTimeFormat('en-US', {
    timeZone: tz,
    weekday: 'long',
  }).format(new Date(`${dateStr}T12:00:00${offset}`));

  const hoursRule = parseOperatingHoursForWeekday(tenant.operating_hours, weekday);
  if (hoursRule.closed) {
    return {
      date: dateStr,
      weekday,
      closed: true,
      operating_hours: tenant.operating_hours || {},
      available_slots: [],
      occupied_slot_hours: [],
      note: `The studio is closed on ${weekday} (${dateStr}). Inform the customer politely and suggest checking the next open day.`,
    };
  }

  const dayStartIso = `${dateStr}T00:00:00${offset}`;
  const dayEndIso = `${dateStr}T23:59:59${offset}`;
  const dayStartUtc = new Date(dayStartIso).toISOString();
  const dayEndUtc = new Date(dayEndIso).toISOString();
  if (new Date(dayEndIso).getTime() <= Date.now()) {
    return {
      date: dateStr,
      weekday,
      past_date: true,
      available_slots: [],
      occupied_slot_hours: [],
      note: `The requested date (${dateStr}) has already passed. Politely ask the customer for an upcoming date.`,
    };
  }

  const busyIntervals: Array<{ start: number; end: number }> = [];

  // 1. Check Supabase bookings overlapping any part of target date (UTC ISO bounds)
  const existingBookings = await dbSelect<BookingRow>(
    env,
    `bookings?tenant_id=eq.${uuid(tenant.id)}&slot_end=gt.${encodeURIComponent(dayStartUtc)}&slot_start=lt.${encodeURIComponent(dayEndUtc)}`
  ).catch(() => []);

  for (const b of existingBookings) {
    busyIntervals.push({
      start: new Date(b.slot_start).getTime(),
      end: new Date(b.slot_end).getTime(),
    });
  }

  // 2. Check Google Calendar freeBusy if connected
  const accessToken = await getGoogleAccessToken(tenant, env);
  if (accessToken) {
    const calId = resolveGoogleCalendarId(tenant, env);
    try {
      const fbRes = await fetch('https://www.googleapis.com/calendar/v3/freeBusy', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          timeMin: dayStartUtc,
          timeMax: dayEndUtc,
          timeZone: tz,
          items: [{ id: calId }],
        }),
        signal: AbortSignal.timeout(6000),
      });
      if (fbRes.ok) {
        const fbJson = (await fbRes.json()) as {
          calendars?: Record<string, { busy?: Array<{ start: string; end: string }> }>;
        };
        const busyList = fbJson.calendars?.[calId]?.busy || [];
        for (const item of busyList) {
          busyIntervals.push({
            start: new Date(item.start).getTime(),
            end: new Date(item.end).getTime(),
          });
        }
      }
    } catch {
      // Fall back to DB intervals for slot listing
    }
  }

  // Generate ALL candidate hourly slots within studio operating hours (skipping 12:00 lunch hour)
  const nowMs = Date.now() + 15 * 60 * 1000;
  const openSlots: string[] = [];
  const occupiedSlots: string[] = [];
  const startHour = Math.ceil(hoursRule.openMin / 60);
  const lastPossibleStartMin = getLastPossibleStartMinute(hoursRule, durationMins);

  for (let hr = startHour; hr * 60 <= lastPossibleStartMin; hr++) {
    if (hr === 12) continue;
    const hh = String(hr).padStart(2, '0');
    const startIso = `${dateStr}T${hh}:00:00${offset}`;
    const startMs = new Date(startIso).getTime();
    const endMs = startMs + durationMins * 60 * 1000;
    if (startMs <= nowMs) continue;

    const overlaps = busyIntervals.some((iv) => startMs < iv.end && endMs > iv.start);
    if (overlaps) {
      occupiedSlots.push(`${dateStr} ${hh}:00`);
    } else if (openSlots.length < 10) {
      openSlots.push(`${dateStr} ${hh}:00`);
    }
  }

  return {
    date: dateStr,
    weekday,
    timezone: tz,
    duration_mins: durationMins,
    lunch_break_hour: '12:00',
    available_slots: openSlots,
    occupied_slot_hours: occupiedSlots,
    note:
      openSlots.length > 0
        ? 'Present these available slots clearly. Note: ONLY 12:00 is lunch break; any time in occupied_slot_hours is already booked by another customer (do not call it lunch break and do not disclose customer info). Ask the customer to pick ONE specific open time along with their Full Name and Contact Phone Number.'
        : 'No open slots found for that date; offer to check the next day.',
  };
}

async function executeCreateBooking(args: Obj, p: ConciergeParams): Promise<Obj> {
  const rawName = str(args.customer_name).trim();
  const rawPhone = str(args.customer_phone).trim();
  const vehicleModel = str(args.vehicle_model).trim();
  const serviceName = str(args.service_name).trim();
  const slotStartRaw = str(args.slot_start).trim();

  const missingFields: string[] = [];
  if (!isValidCustomerName(rawName)) {
    missingFields.push('customer_name (full name)');
  }
  if (!isValidPhoneNumber(rawPhone)) {
    missingFields.push('customer_phone (contact phone number)');
  }
  if (!vehicleModel) {
    missingFields.push('vehicle_model');
  }
  if (!serviceName) {
    missingFields.push('service_name');
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(slotStartRaw)) {
    missingFields.push('slot_start (YYYY-MM-DDTHH:mm)');
  }

  if (missingFields.length > 0) {
    return {
      ok: false,
      blocked_reason: 'MISSING_REQUIRED_CUSTOMER_DETAILS',
      missing_fields: missingFields,
      instruction:
        'Do NOT tell the customer the slot is reserved yet. Politely ask the customer for the missing details (especially their full name and contact phone number) in one clear message so you can lock the slot.',
    };
  }

  // Guard 1: If the previous assistant reply offered 2+ slot times (e.g. "1:00 PM or 3:00 PM") and
  // the customer's latest message only gave a name/phone without explicitly picking one time, block!
  if (
    lastModelOfferedMultipleTimes(p.history) &&
    !isExplicitSlotSelectionPresent(p.userText) &&
    !isExplicitSlotSelectionPresent(p.latestText)
  ) {
    return {
      ok: false,
      blocked_reason: 'SLOT_CHOICE_NOT_CONFIRMED_BY_CUSTOMER',
      instruction:
        'You offered multiple time slots in your previous message, and the customer only sent their contact details without choosing ONE specific time slot. Do NOT guess a time or use a previously occupied slot. Confirm you received their details and ask which exact open time slot they prefer.',
    };
  }

  const customerName = String(rawName).replace(/\s+/g, ' ');
  const customerPhone = normalizePhoneNumber(rawPhone);
  const tz = p.tenant.timezone || 'Asia/Kuala_Lumpur';
  const datePart = slotStartRaw.slice(0, 10);
  const timePart = slotStartRaw.slice(11, 16);
  const startHour = parseInt(timePart.slice(0, 2), 10);

  // Guard 2: Verify args.slot_start hour matches the customer's explicitly requested hour (e.g., 1 tgh hari -> 13:00, NEVER 14:00!)
  const requestedHour = resolveCustomerRequestedHour(p.latestText, p.userText, p.history);
  if (requestedHour !== null && startHour !== requestedHour) {
    const expectedHH = `${String(requestedHour).padStart(2, '0')}:00`;
    return {
      ok: false,
      blocked_reason: 'REQUESTED_TIME_MISMATCH',
      attempted_slot: `${datePart}T${timePart}`,
      expected_hour_local: expectedHH,
      instruction: `The customer explicitly requested ${expectedHH} (${datePart}T${expectedHH}), NOT ${timePart}. Retry create_booking using slot_start "${datePart}T${expectedHH}"!`,
    };
  }

  const offset = getTzOffsetString(tz, datePart);
  const slotStartIso = `${datePart}T${timePart}:00${offset}`;
  const startDate = new Date(slotStartIso);
  if (Number.isNaN(startDate.getTime())) {
    return { ok: false, error: 'Invalid slot_start timestamp' };
  }

  // Reject past timestamps
  if (startDate.getTime() < Date.now() - 5 * 60 * 1000) {
    return {
      ok: false,
      blocked_reason: 'PAST_TIMESTAMP_NOT_ALLOWED',
      instruction:
        'The requested appointment time is in the past. Politely inform the customer and ask for an upcoming date and time.',
    };
  }

  const savedVehicles = Array.isArray(p.customerProfile?.vehicles)
    ? p.customerProfile!.vehicles
    : [];
  const matchedSvc = matchCatalogServiceForVehicle(
    p.services,
    serviceName,
    vehicleModel,
    savedVehicles
  );

  const durationMins = matchedSvc?.duration_mins || 120;
  const quotedAmount = matchedSvc?.base_price ?? 0;
  const currency = String(matchedSvc?.currency || 'MYR').toUpperCase();
  const resolvedServiceName = matchedSvc?.name || serviceName;
  const endDate = new Date(startDate.getTime() + durationMins * 60 * 1000);
  const slotEndIso = endDate.toISOString();

  // Validate studio operating hours, lunch hour (12:00), and duration-aware closing cutoff
  const weekday = new Intl.DateTimeFormat('en-US', {
    timeZone: tz,
    weekday: 'long',
  }).format(new Date(`${datePart}T12:00:00${offset}`));
  const hoursRule = parseOperatingHoursForWeekday(p.tenant.operating_hours, weekday);
  const startMinsOfDay = startHour * 60 + parseInt(timePart.slice(3, 5), 10);
  const lastPossibleStartMin = getLastPossibleStartMinute(hoursRule, durationMins);

  if (
    hoursRule.closed ||
    startMinsOfDay < hoursRule.openMin ||
    startMinsOfDay > lastPossibleStartMin ||
    startHour === 12
  ) {
    const alternatives = await executeCheckCalendarSlots(p.tenant, datePart, durationMins, p.env);
    return {
      ok: false,
      blocked_reason:
        startHour === 12 ? 'LUNCH_HOUR_UNAVAILABLE' : 'STUDIO_CLOSED_OR_OUTSIDE_HOURS',
      weekday,
      operating_hours: p.tenant.operating_hours || {},
      available_slots: alternatives.available_slots || [],
      instruction:
        startHour === 12
          ? `12:00 is the studio lunch break and unavailable. Offer the valid available_slots listed above and ask the customer to choose one.`
          : `The studio is closed or cannot fit a ${durationMins}-minute service starting at ${timePart} on ${weekday}. Offer valid available_slots or check the next open day.`,
    };
  }

  // Strict idempotency check: ONLY treat as a duplicate retry if it is the exact same customer_id
  // AND the same customer_name + vehicle_model + service_name
  const existingCustomerBookings = await dbSelect<BookingRow>(
    p.env,
    `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&slot_start=eq.${encodeURIComponent(startDate.toISOString())}&limit=1`
  ).catch(() => []);

  if (existingCustomerBookings.length > 0) {
    const existing = existingCustomerBookings[0];
    const isExactSameBookingRetry =
      String(existing.customer_name ?? '').trim().toLowerCase() === customerName.toLowerCase() &&
      String(existing.vehicle_model ?? '').trim().toLowerCase() === vehicleModel.toLowerCase() &&
      String(existing.service_name ?? '').trim().toLowerCase() === resolvedServiceName.toLowerCase();

    if (isExactSameBookingRetry) {
      await patchBookingRowSafe(
        existing.id,
        p.tenant.id,
        { customer_phone: customerPhone },
        p.env
      );
      await syncCustomerProfile(
        p.tenant.id,
        p.conversation.customer_id,
        { fullName: customerName, phoneNumber: customerPhone, vehicleModel },
        p.env
      );
      const summary: BookingSummaryCard = {
        bookingId: existing.id,
        customerName: existing.customer_name,
        customerPhone,
        vehicleModel: existing.vehicle_model,
        serviceName: existing.service_name,
        slotStartLocal: `${datePart} ${timePart}`,
        quotedAmount: existing.quoted_amount,
        currency,
        depositLink: resolveVerifiedDepositLink(p.tenant.deposit_link),
        depositPaid: existing.deposit_paid,
      };
      p.state.booked = true;
      p.state.bookingSummary = summary;
      return { ok: true, idempotent_updated: true, booking: summary };
    }

    const alternatives = await executeCheckCalendarSlots(p.tenant, datePart, durationMins, p.env);
    return {
      ok: false,
      blocked_reason: 'SLOT_ALREADY_TAKEN',
      available_slots: alternatives.available_slots || [],
      instruction: `The ${datePart} ${timePart} slot is ALREADY OCCUPIED and cannot be booked. Do NOT tell the customer it is reserved. Politely inform them that ${timePart} is taken, share the exact open available_slots above, and ask which open slot they want.`,
    };
  }

  // Fail-closed cross-customer & Google Calendar overlap verification
  const availability = await verifySlotAvailability({
    tenant: p.tenant,
    datePart,
    startDate,
    endDate,
    offset,
    tz,
    env: p.env,
  });

  if (!availability.available) {
    const alternatives =
      availability.reason === 'SLOT_ALREADY_TAKEN'
        ? await executeCheckCalendarSlots(p.tenant, datePart, durationMins, p.env)
        : { available_slots: [] };
    return {
      ok: false,
      blocked_reason: availability.reason,
      detail: availability.detail,
      available_slots: alternatives.available_slots || [],
      instruction:
        availability.reason === 'SLOT_ALREADY_TAKEN'
          ? `The ${datePart} ${timePart} slot is ALREADY OCCUPIED. Do NOT confirm a booking for ${timePart}. Politely tell the customer ${timePart} is taken, offer the exact open available_slots listed above, and ask which one they prefer.`
          : 'Unable to verify live calendar availability right now. Do NOT confirm a booking; ask the customer to try again in a moment.',
    };
  }

  // Create Google Calendar [Tentative] event with explicit studio-local RFC3339 timestamps (+08:00)
  let googleEventId: string | null = null;
  if (availability.accessToken) {
    const calId = resolveGoogleCalendarId(p.tenant, p.env);
    await ensureGoogleCalendarTimezone(calId, tz, availability.accessToken);
    try {
      const calRes = await fetch(
        `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${availability.accessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            summary: `[Tentative] ${resolvedServiceName} - ${vehicleModel} (${customerName})`,
            description: [
              `Customer Name: ${customerName}`,
              `Phone Number: ${customerPhone}`,
              `Vehicle: ${vehicleModel}`,
              `Package: ${resolvedServiceName}`,
              `Local Slot (${tz}): ${datePart} ${timePart}`,
              `Quoted Amount: ${quotedAmount > 0 ? `${currency} ${quotedAmount}` : 'Custom quote upon inspection'}`,
              `Status: Awaiting Deposit`,
            ].join('\n'),
            start: { dateTime: formatLocalRfc3339(startDate, tz), timeZone: tz },
            end: { dateTime: formatLocalRfc3339(endDate, tz), timeZone: tz },
          }),
          signal: AbortSignal.timeout(6500),
        }
      );
      if (calRes.ok) {
        const calJson = (await calRes.json()) as { id?: string };
        googleEventId = calJson.id || null;
      }
    } catch {
      // Continue saving in Supabase even if Google Calendar event creation hiccups
    }
  }

  const basePayload: Obj = {
    tenant_id: p.tenant.id,
    customer_id: p.conversation.customer_id,
    customer_name: customerName,
    customer_phone: customerPhone,
    vehicle_model: vehicleModel,
    ...(matchedSvc?.id ? { service_id: matchedSvc.id } : {}),
    service_name: resolvedServiceName,
    slot_start: startDate.toISOString(),
    slot_end: slotEndIso,
    quoted_amount: quotedAmount,
    deposit_paid: false,
    google_event_id: googleEventId,
  };

  let inserted: BookingRow | null = null;
  try {
    inserted = await dbInsert<BookingRow>(p.env, 'bookings', basePayload);
  } catch {
    const fallbackPayload = { ...basePayload };
    delete fallbackPayload.customer_phone;
    inserted = await dbInsert<BookingRow>(p.env, 'bookings', fallbackPayload);
  }

  // Post-insert concurrent race-condition guard
  if (inserted?.id) {
    const overlappingAfterInsert = await dbSelect<BookingRow & { created_at?: string }>(
      p.env,
      `bookings?tenant_id=eq.${uuid(p.tenant.id)}&slot_end=gt.${encodeURIComponent(startDate.toISOString())}&slot_start=lt.${encodeURIComponent(slotEndIso)}&order=created_at.asc,id.asc`
    ).catch(() => []);

    if (overlappingAfterInsert.length > 1 && overlappingAfterInsert[0].id !== inserted.id) {
      await dbDelete(
        p.env,
        `bookings?id=eq.${uuid(inserted.id)}&tenant_id=eq.${uuid(p.tenant.id)}`
      ).catch(() => null);
      if (googleEventId && availability.accessToken) {
        const calId = resolveGoogleCalendarId(p.tenant, p.env);
        await fetch(
          `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events/${encodeURIComponent(googleEventId)}`,
          {
            method: 'DELETE',
            headers: { Authorization: `Bearer ${availability.accessToken}` },
            signal: AbortSignal.timeout(4000),
          }
        ).catch(() => null);
      }
      const alternatives = await executeCheckCalendarSlots(p.tenant, datePart, durationMins, p.env);
      return {
        ok: false,
        blocked_reason: 'SLOT_ALREADY_TAKEN',
        available_slots: alternatives.available_slots || [],
        instruction: `The ${datePart} ${timePart} slot was just claimed by another booking. Do NOT confirm it. Offer the remaining available_slots above.`,
      };
    }
  }

  await syncCustomerProfile(
    p.tenant.id,
    p.conversation.customer_id,
    {
      fullName: customerName,
      phoneNumber: customerPhone,
      vehicleModel,
      serviceName: resolvedServiceName,
    },
    p.env
  );

  const summary: BookingSummaryCard = {
    bookingId: inserted?.id || 'pending',
    customerName,
    customerPhone,
    vehicleModel,
    serviceName: resolvedServiceName,
    slotStartLocal: `${datePart} ${timePart}`,
    quotedAmount,
    currency,
    depositLink: resolveVerifiedDepositLink(p.tenant.deposit_link),
    depositPaid: false,
  };

  p.state.booked = true;
  p.state.bookingSummary = summary;

  return {
    ok: true,
    booking: summary,
  };
}

async function patchBookingRowSafe(
  bookingId: string,
  tenantId: string,
  patch: Obj,
  env: Env
): Promise<void> {
  const filter = `bookings?id=eq.${uuid(bookingId)}&tenant_id=eq.${uuid(tenantId)}`;
  try {
    await dbPatch(env, filter, patch);
  } catch {
    if ('customer_phone' in patch) {
      const withoutPhone = { ...patch };
      delete withoutPhone.customer_phone;
      if (Object.keys(withoutPhone).length > 0) {
        await dbPatch(env, filter, withoutPhone).catch(() => null);
      }
    }
  }
}

async function executeUpdateBookingDetails(args: Obj, p: ConciergeParams): Promise<Obj> {
  const requestedId = str(args.booking_id).trim();
  const nowGraceIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const query = UUID_RE.test(requestedId)
    ? `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&id=eq.${uuid(requestedId)}&limit=1`
    : `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&slot_end=gte.${encodeURIComponent(nowGraceIso)}&order=slot_start.asc&limit=5`;

  const bookings = await dbSelect<BookingRow>(p.env, query);
  if (bookings.length === 0) {
    return {
      ok: false,
      error: 'No existing upcoming booking found to update. Collect name, phone, vehicle, package, and slot first.',
    };
  }
  if (!UUID_RE.test(requestedId) && bookings.length > 1) {
    const tz = p.tenant.timezone || 'Asia/Kuala_Lumpur';
    return {
      ok: false,
      blocked_reason: 'MULTIPLE_BOOKINGS_AMBIGUOUS',
      bookings: bookings.map((b) => ({
        booking_id: b.id,
        service_name: b.service_name,
        vehicle_model: b.vehicle_model,
        slot_start_local: formatLocalDateTime(b.slot_start, tz),
      })),
      instruction:
        'The customer has multiple upcoming bookings. Ask which specific booking they want to update before calling update_booking_details with booking_id.',
    };
  }

  const target = bookings[0];
  const tz = p.tenant.timezone || 'Asia/Kuala_Lumpur';
  const targetLocal = getLocalDateTimeParts(target.slot_start, tz);

  // CRITICAL GUARD: Prevent hijacking an existing booking at a DIFFERENT hour when the customer
  // actually picked a NEW slot (e.g., "1 tgh hari lah" -> 13:00) and then gave their phone number!
  const requestedHour = resolveCustomerRequestedHour(p.latestText, p.userText, p.history);
  if (requestedHour !== null && requestedHour !== targetLocal.hour) {
    const expectedHH = `${String(requestedHour).padStart(2, '0')}:00`;
    return {
      ok: false,
      blocked_reason: 'SLOT_MISMATCH_USE_CREATE_OR_RESCHEDULE',
      existing_booking_slot_local: `${targetLocal.datePart} ${targetLocal.timePart}`,
      customer_requested_hour_local: expectedHH,
      instruction: `The customer explicitly requested ${expectedHH}, which does NOT match the existing booking at ${targetLocal.timePart}. Do NOT call update_booking_details! Call create_booking for the new ${expectedHH} slot (or reschedule_booking to ${targetLocal.datePart}T${expectedHH} if they asked to move their existing booking).`,
    };
  }

  const updatedName = isValidCustomerName(str(args.customer_name))
    ? str(args.customer_name).trim().replace(/\s+/g, ' ')
    : target.customer_name;
  const updatedPhone = isValidPhoneNumber(str(args.customer_phone))
    ? normalizePhoneNumber(str(args.customer_phone))
    : resolveDisplayCustomerPhone(
        target.customer_phone,
        p.customerProfile?.phone_number,
        p.inboundPhone
      );
  const updatedVehicle = str(args.vehicle_model).trim() || target.vehicle_model;

  const savedVehicles = Array.isArray(p.customerProfile?.vehicles)
    ? p.customerProfile!.vehicles
    : [];
  const tierMatchedSvc = matchCatalogServiceForVehicle(
    p.services,
    target.service_name,
    updatedVehicle,
    savedVehicles
  );
  const effectiveServiceName = tierMatchedSvc?.name || target.service_name;
  const effectiveQuotedAmount = tierMatchedSvc ? tierMatchedSvc.base_price : target.quoted_amount;

  const startDate = new Date(target.slot_start);
  const oldEndMs = new Date(target.slot_end).getTime();
  const newEndDate = tierMatchedSvc
    ? new Date(startDate.getTime() + (tierMatchedSvc.duration_mins || 120) * 60 * 1000)
    : new Date(target.slot_end);

  const datePart = targetLocal.datePart;
  const timePart = targetLocal.timePart;
  const offset = getTzOffsetString(tz, datePart);

  let effectiveSlotEndDate = new Date(target.slot_end);
  if (newEndDate.getTime() > oldEndMs) {
    const avail = await verifySlotAvailability({
      tenant: p.tenant,
      datePart,
      startDate,
      endDate: newEndDate,
      offset,
      tz,
      env: p.env,
      excludeBookingId: target.id,
      excludeGoogleEventId: target.google_event_id,
    });
    if (!avail.available) {
      return {
        ok: false,
        blocked_reason:
          avail.reason === 'SLOT_ALREADY_TAKEN'
            ? 'MODIFIED_DURATION_OVERLAPS_NEXT_BOOKING'
            : avail.reason,
        instruction:
          'Changing to this vehicle tier requires a longer service duration that overlaps the next appointment. Offer to reschedule via check_calendar_slots.',
      };
    }
    effectiveSlotEndDate = newEndDate;
  }

  await patchBookingRowSafe(
    target.id,
    p.tenant.id,
    {
      customer_name: updatedName,
      customer_phone: updatedPhone,
      vehicle_model: updatedVehicle,
      ...(tierMatchedSvc?.id ? { service_id: tierMatchedSvc.id } : {}),
      service_name: effectiveServiceName,
      quoted_amount: effectiveQuotedAmount,
      slot_end: effectiveSlotEndDate.toISOString(),
    },
    p.env
  );

  if (target.google_event_id) {
    const accessToken = await getGoogleAccessToken(p.tenant, p.env);
    if (accessToken) {
      const calId = resolveGoogleCalendarId(p.tenant, p.env);
      await ensureGoogleCalendarTimezone(calId, tz, accessToken);
      await fetch(
        `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events/${encodeURIComponent(target.google_event_id)}`,
        {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            summary: `[Tentative] ${effectiveServiceName} - ${updatedVehicle} (${updatedName})`,
            end: { dateTime: formatLocalRfc3339(effectiveSlotEndDate, tz), timeZone: tz },
            description: [
              `Customer Name: ${updatedName}`,
              `Phone Number: ${updatedPhone}`,
              `Vehicle: ${updatedVehicle}`,
              `Package: ${effectiveServiceName}`,
              `Local Slot (${tz}): ${datePart} ${timePart}`,
              `Status: ${target.deposit_paid ? 'Confirmed' : 'Awaiting Deposit'}`,
            ].join('\n'),
          }),
          signal: AbortSignal.timeout(5000),
        }
      ).catch(() => null);
    }
  }

  await syncCustomerProfile(
    p.tenant.id,
    p.conversation.customer_id,
    {
      fullName: updatedName,
      phoneNumber: updatedPhone,
      vehicleModel: updatedVehicle,
    },
    p.env
  );

  const currency = String(tierMatchedSvc?.currency || 'MYR').toUpperCase();
  const summary: BookingSummaryCard = {
    bookingId: target.id,
    customerName: updatedName,
    customerPhone: updatedPhone,
    vehicleModel: updatedVehicle,
    serviceName: effectiveServiceName,
    slotStartLocal: `${datePart} ${timePart}`,
    quotedAmount: effectiveQuotedAmount,
    currency,
    depositLink: resolveVerifiedDepositLink(p.tenant.deposit_link),
    depositPaid: target.deposit_paid,
  };

  p.state.booked = true;
  p.state.bookingSummary = summary;
  return { ok: true, updated: true, booking: summary };
}

async function executeModifyBookingService(args: Obj, p: ConciergeParams): Promise<Obj> {
  const newServiceRaw = str(args.new_service_name).trim();
  if (!newServiceRaw) {
    return { ok: false, error: 'new_service_name is required.' };
  }

  const tz = p.tenant.timezone || 'Asia/Kuala_Lumpur';
  const requestedId = str(args.booking_id).trim();
  const nowGraceIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const query = UUID_RE.test(requestedId)
    ? `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&id=eq.${uuid(requestedId)}&limit=1`
    : `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&slot_end=gte.${encodeURIComponent(nowGraceIso)}&order=slot_start.asc&limit=5`;

  const bookings = await dbSelect<BookingRow>(p.env, query);
  if (bookings.length === 0) return { ok: false, error: 'No active booking found to modify.' };
  if (!UUID_RE.test(requestedId) && bookings.length > 1) {
    return {
      ok: false,
      blocked_reason: 'MULTIPLE_BOOKINGS_AMBIGUOUS',
      bookings: bookings.map((b) => ({
        booking_id: b.id,
        service_name: b.service_name,
        vehicle_model: b.vehicle_model,
        slot_start_local: formatLocalDateTime(b.slot_start, tz),
      })),
      instruction:
        'The customer has multiple upcoming bookings. Ask which booking they want to modify before calling modify_booking_service with booking_id.',
    };
  }

  const target = bookings[0];
  const savedVehicles = Array.isArray(p.customerProfile?.vehicles)
    ? p.customerProfile!.vehicles
    : [];
  const matchedSvc = matchCatalogServiceForVehicle(
    p.services,
    newServiceRaw,
    target.vehicle_model,
    savedVehicles
  );

  if (!matchedSvc) {
    return {
      ok: false,
      error: `Service "${newServiceRaw}" not found in active catalog.`,
    };
  }

  const startDate = new Date(target.slot_start);
  const newDurationMins = matchedSvc.duration_mins || 120;
  const newEndDate = new Date(startDate.getTime() + newDurationMins * 60 * 1000);
  const newEndIso = newEndDate.toISOString();

  const localParts = getLocalDateTimeParts(startDate, tz);
  const datePart = localParts.datePart;
  const timePart = localParts.timePart;
  const offset = getTzOffsetString(tz, datePart);

  const weekday = new Intl.DateTimeFormat('en-US', {
    timeZone: tz,
    weekday: 'long',
  }).format(new Date(`${datePart}T12:00:00${offset}`));
  const hoursRule = parseOperatingHoursForWeekday(p.tenant.operating_hours, weekday);
  const startMinsOfDay = localParts.hour * 60 + localParts.minute;
  const lastPossibleStartMin = getLastPossibleStartMinute(hoursRule, newDurationMins);

  if (hoursRule.closed || startMinsOfDay > lastPossibleStartMin) {
    const alternatives = await executeCheckCalendarSlots(p.tenant, datePart, newDurationMins, p.env);
    return {
      ok: false,
      blocked_reason: 'MODIFIED_DURATION_EXCEEDS_CLOSING_HOURS',
      available_slots: alternatives.available_slots || [],
      instruction:
        'Switching to that longer package exceeds studio closing hours at the current appointment time. Offer earlier available_slots or another open day.',
    };
  }

  const availability = await verifySlotAvailability({
    tenant: p.tenant,
    datePart,
    startDate,
    endDate: newEndDate,
    offset,
    tz,
    env: p.env,
    excludeBookingId: target.id,
    excludeGoogleEventId: target.google_event_id,
  });

  if (!availability.available) {
    const alternatives =
      availability.reason === 'SLOT_ALREADY_TAKEN'
        ? await executeCheckCalendarSlots(p.tenant, datePart, newDurationMins, p.env)
        : { available_slots: [] };
    return {
      ok: false,
      blocked_reason:
        availability.reason === 'SLOT_ALREADY_TAKEN'
          ? 'MODIFIED_DURATION_OVERLAPS_NEXT_BOOKING'
          : availability.reason,
      available_slots: alternatives.available_slots || [],
      instruction:
        'Switching to that longer package causes an overlap with the next appointment on the calendar. Offer the open available_slots above to reschedule.',
    };
  }

  const currency = String(matchedSvc.currency || 'MYR').toUpperCase();
  await patchBookingRowSafe(
    target.id,
    p.tenant.id,
    {
      service_id: matchedSvc.id,
      service_name: matchedSvc.name,
      slot_end: newEndIso,
      quoted_amount: matchedSvc.base_price,
    },
    p.env
  );

  if (target.google_event_id && availability.accessToken) {
    const calId = resolveGoogleCalendarId(p.tenant, p.env);
    await ensureGoogleCalendarTimezone(calId, tz, availability.accessToken);
    await fetch(
      `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events/${encodeURIComponent(target.google_event_id)}`,
      {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${availability.accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          summary: `[Tentative] ${matchedSvc.name} - ${target.vehicle_model} (${target.customer_name})`,
          end: { dateTime: formatLocalRfc3339(newEndDate, tz), timeZone: tz },
        }),
        signal: AbortSignal.timeout(5000),
      }
    ).catch(() => null);
  }

  const summary: BookingSummaryCard = {
    bookingId: target.id,
    customerName: target.customer_name,
    customerPhone: resolveDisplayCustomerPhone(
      target.customer_phone,
      p.customerProfile?.phone_number,
      p.inboundPhone
    ),
    vehicleModel: target.vehicle_model,
    serviceName: matchedSvc.name,
    slotStartLocal: `${datePart} ${timePart}`,
    quotedAmount: matchedSvc.base_price,
    currency,
    depositLink: resolveVerifiedDepositLink(p.tenant.deposit_link),
    depositPaid: target.deposit_paid,
  };
  p.state.booked = true;
  p.state.bookingSummary = summary;

  return { ok: true, modified: true, booking: summary };
}

async function executeRescheduleBooking(args: Obj, p: ConciergeParams): Promise<Obj> {
  const newSlotRaw = str(args.new_slot_start).trim();
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(newSlotRaw)) {
    return { ok: false, error: 'new_slot_start must be YYYY-MM-DDTHH:mm' };
  }

  const tz = p.tenant.timezone || 'Asia/Kuala_Lumpur';
  const datePart = newSlotRaw.slice(0, 10);
  const timePart = newSlotRaw.slice(11, 16);
  const startHour = parseInt(timePart.slice(0, 2), 10);

  // Verify reschedule hour matches the customer's explicitly requested hour (e.g., "nak tukar ke 9 am lah" -> 09:00)
  const requestedHour = resolveCustomerRequestedHour(p.latestText, p.userText, p.history);
  if (requestedHour !== null && startHour !== requestedHour) {
    const expectedHH = `${String(requestedHour).padStart(2, '0')}:00`;
    return {
      ok: false,
      blocked_reason: 'REQUESTED_TIME_MISMATCH',
      attempted_slot: `${datePart}T${timePart}`,
      expected_hour_local: expectedHH,
      instruction: `The customer explicitly requested ${expectedHH} (${datePart}T${expectedHH}), NOT ${timePart}. Retry reschedule_booking with new_slot_start "${datePart}T${expectedHH}"!`,
    };
  }

  const requestedId = str(args.booking_id).trim();
  const nowGraceIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const query = UUID_RE.test(requestedId)
    ? `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&id=eq.${uuid(requestedId)}&limit=1`
    : `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&slot_end=gte.${encodeURIComponent(nowGraceIso)}&order=slot_start.asc&limit=5`;

  const bookings = await dbSelect<BookingRow>(p.env, query);
  if (bookings.length === 0) return { ok: false, error: 'No active booking found' };
  if (!UUID_RE.test(requestedId) && bookings.length > 1) {
    return {
      ok: false,
      blocked_reason: 'MULTIPLE_BOOKINGS_AMBIGUOUS',
      bookings: bookings.map((b) => ({
        booking_id: b.id,
        service_name: b.service_name,
        vehicle_model: b.vehicle_model,
        slot_start_local: formatLocalDateTime(b.slot_start, tz),
      })),
      instruction:
        'The customer has multiple upcoming bookings. Ask which specific booking they want to reschedule before calling reschedule_booking with booking_id.',
    };
  }
  const target = bookings[0];

  const durationMs = Math.max(
    new Date(target.slot_end).getTime() - new Date(target.slot_start).getTime(),
    3600000
  );
  const durationMins = Math.round(durationMs / 60000);
  const offset = getTzOffsetString(tz, datePart);
  const newStart = new Date(`${datePart}T${timePart}:00${offset}`);
  const newEnd = new Date(newStart.getTime() + durationMs);

  if (Number.isNaN(newStart.getTime()) || newStart.getTime() < Date.now() - 5 * 60 * 1000) {
    return {
      ok: false,
      blocked_reason: 'PAST_TIMESTAMP_NOT_ALLOWED',
      instruction: 'The new slot time is in the past. Ask the customer for an upcoming date and time.',
    };
  }

  const weekday = new Intl.DateTimeFormat('en-US', {
    timeZone: tz,
    weekday: 'long',
  }).format(new Date(`${datePart}T12:00:00${offset}`));
  const hoursRule = parseOperatingHoursForWeekday(p.tenant.operating_hours, weekday);
  const startMinsOfDay = startHour * 60 + parseInt(timePart.slice(3, 5), 10);
  const lastPossibleStartMin = getLastPossibleStartMinute(hoursRule, durationMins);

  if (
    hoursRule.closed ||
    startMinsOfDay < hoursRule.openMin ||
    startMinsOfDay > lastPossibleStartMin ||
    startHour === 12
  ) {
    const alternatives = await executeCheckCalendarSlots(p.tenant, datePart, durationMins, p.env);
    return {
      ok: false,
      blocked_reason:
        startHour === 12 ? 'LUNCH_HOUR_UNAVAILABLE' : 'STUDIO_CLOSED_OR_OUTSIDE_HOURS',
      weekday,
      operating_hours: p.tenant.operating_hours || {},
      available_slots: alternatives.available_slots || [],
      instruction: `The studio is closed, on lunch break, or cannot fit a ${durationMins}-minute service at ${timePart} on ${weekday}. Offer the valid available_slots above.`,
    };
  }

  const availability = await verifySlotAvailability({
    tenant: p.tenant,
    datePart,
    startDate: newStart,
    endDate: newEnd,
    offset,
    tz,
    env: p.env,
    excludeBookingId: target.id,
    excludeGoogleEventId: target.google_event_id,
  });

  if (!availability.available) {
    const alternatives =
      availability.reason === 'SLOT_ALREADY_TAKEN'
        ? await executeCheckCalendarSlots(p.tenant, datePart, durationMins, p.env)
        : { available_slots: [] };
    return {
      ok: false,
      blocked_reason: availability.reason,
      detail: availability.detail,
      available_slots: alternatives.available_slots || [],
      instruction:
        availability.reason === 'SLOT_ALREADY_TAKEN'
          ? `The ${datePart} ${timePart} slot is ALREADY OCCUPIED. Do NOT reschedule into ${timePart}. Offer the open available_slots listed above.`
          : 'Unable to verify live calendar availability right now. Ask the customer to try again in a moment.',
    };
  }

  await dbPatch(
    p.env,
    `bookings?id=eq.${uuid(target.id)}&tenant_id=eq.${uuid(p.tenant.id)}`,
    {
      slot_start: newStart.toISOString(),
      slot_end: newEnd.toISOString(),
    }
  );

  if (target.google_event_id && availability.accessToken) {
    const calId = resolveGoogleCalendarId(p.tenant, p.env);
    await ensureGoogleCalendarTimezone(calId, tz, availability.accessToken);
    await fetch(
      `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events/${encodeURIComponent(target.google_event_id)}`,
      {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${availability.accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          start: { dateTime: formatLocalRfc3339(newStart, tz), timeZone: tz },
          end: { dateTime: formatLocalRfc3339(newEnd, tz), timeZone: tz },
        }),
        signal: AbortSignal.timeout(5000),
      }
    ).catch(() => null);
  }

  const matchedSvc = p.services.find(
    (s) => String(s.name ?? '').toLowerCase() === String(target.service_name ?? '').toLowerCase()
  );
  const currency = String(matchedSvc?.currency || 'MYR').toUpperCase();
  const summary: BookingSummaryCard = {
    bookingId: target.id,
    customerName: target.customer_name,
    customerPhone: resolveDisplayCustomerPhone(
      target.customer_phone,
      p.customerProfile?.phone_number,
      p.inboundPhone
    ),
    vehicleModel: target.vehicle_model,
    serviceName: target.service_name,
    slotStartLocal: `${datePart} ${timePart}`,
    quotedAmount: target.quoted_amount,
    currency,
    depositLink: resolveVerifiedDepositLink(p.tenant.deposit_link),
    depositPaid: target.deposit_paid,
  };
  p.state.booked = true;
  p.state.bookingSummary = summary;

  return {
    ok: true,
    booking: summary,
  };
}

async function executeCancelBooking(args: Obj, p: ConciergeParams): Promise<Obj> {
  const requestedId = str(args.booking_id).trim();
  const nowGraceIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const query = UUID_RE.test(requestedId)
    ? `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&id=eq.${uuid(requestedId)}&limit=1`
    : `bookings?tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}&slot_end=gte.${encodeURIComponent(nowGraceIso)}&order=slot_start.asc&limit=5`;

  const bookings = await dbSelect<BookingRow>(p.env, query);
  if (bookings.length === 0) return { ok: false, error: 'No active booking found to cancel' };
  if (!UUID_RE.test(requestedId) && bookings.length > 1) {
    return {
      ok: false,
      blocked_reason: 'MULTIPLE_BOOKINGS_AMBIGUOUS',
      bookings: bookings.map((b) => ({
        booking_id: b.id,
        service_name: b.service_name,
        vehicle_model: b.vehicle_model,
        slot_start: b.slot_start,
      })),
      instruction:
        'The customer has multiple upcoming bookings. Ask which specific booking they want to cancel before calling cancel_booking with booking_id.',
    };
  }
  const target = bookings[0];

  const explicitlyConfirmed =
    args.confirmed === true ||
    /\b(?:cancel|batal|confirm|yes|ya|yeah|proceed|jadi|terus)\b/i.test(p.latestText) ||
    /(?:取消|确认|確定|ரத்து)/u.test(p.latestText);

  if (!explicitlyConfirmed) {
    return {
      ok: false,
      blocked_reason: 'CONFIRMATION_REQUIRED_BEFORE_CANCEL',
      booking: {
        booking_id: target.id,
        service_name: target.service_name,
        vehicle_model: target.vehicle_model,
        slot_start: target.slot_start,
      },
      instruction:
        'Ask the customer to confirm they want to cancel this specific booking before deleting it.',
    };
  }

  await dbDelete(
    p.env,
    `bookings?id=eq.${uuid(target.id)}&tenant_id=eq.${uuid(p.tenant.id)}&customer_id=eq.${pgEq(p.conversation.customer_id)}`
  );
  if (target.google_event_id) {
    const accessToken = await getGoogleAccessToken(p.tenant, p.env);
    if (accessToken) {
      const calId = resolveGoogleCalendarId(p.tenant, p.env);
      await fetch(
        `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calId)}/events/${encodeURIComponent(target.google_event_id)}`,
        {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${accessToken}` },
          signal: AbortSignal.timeout(5000),
        }
      ).catch(() => null);
    }
  }
  return { ok: true, cancelled_booking_id: target.id, cancelled_service: target.service_name };
}

async function executeEscalateToHuman(reason: string, p: ConciergeParams): Promise<Obj> {
  const combinedText = `${String(p.userText ?? '')}\n${String(p.latestText ?? '')}`.toLowerCase();
  const hasExplicitEscalationTrigger =
    /\b(?:owner|manager|human|staff|person|accident|collision|fleet|insurance|complaint|refund|sambung|tauke|taukeh|pengurus|kemalangan|eksiden|insurans|aduan|komplen|bayar\s+balik)\b/i.test(
      combinedText
    ) ||
    /(?:老板|老闆|经理|經理|真人|人工|客服|车祸|車禍|保险|保險|投诉|投訴|退款|退钱|退錢|车队|車隊|உரிமையாளர்|மேலாளர்|விபத்து|புகார்)/u.test(
      combinedText
    );

  const isRoutineQuery =
    !hasExplicitEscalationTrigger &&
    /\b(?:slot|slots|book|available|location|lokasi|kat\s+mana|kat\s+mane|maps|waze|cakap|english|melayu|malay|tamil|tint|polish|wash|coating|ppf)\b/i.test(
      combinedText
    );

  if (isRoutineQuery) {
    return {
      ok: false,
      blocked_reason: 'ROUTINE_QUERY_DO_NOT_ESCALATE',
      instruction:
        'Do NOT escalate this to the owner. Handle it directly using your catalog, studio info, or check_calendar_slots tool.',
    };
  }

  const pausedUntil = new Date(Date.now() + PAUSE_MS).toISOString();
  await dbPatch(
    p.env,
    `conversations?id=eq.${uuid(p.conversation.id)}&tenant_id=eq.${uuid(p.tenant.id)}`,
    {
      lead_status: 'escalated',
      ai_paused_until: pausedUntil,
    }
  );
  p.state.escalated = true;
  return { ok: true, escalated: true, paused_until: pausedUntil, reason };
}

// ============================================================================
// 10. DETERMINISTIC BOOKING CARD FORMATTER & CONCIERGE ORCHESTRATION
// ============================================================================

function formatBookingConfirmationCard(card: BookingSummaryCard, lang: Language): string {
  const priceLine =
    card.quotedAmount > 0
      ? `${card.currency} ${Number(card.quotedAmount).toFixed(0)}`
      : lang === 'Malaysian Bahasa Melayu'
        ? 'Custom quote (semakan di studio)'
        : lang === 'Tamil'
          ? 'நேரடி ஆய்வுக்குப் பின் கட்டணம்'
          : 'Custom quote (upon inspection)';

  const hasValidDepositLink = Boolean(card.depositLink);

  if (lang === 'Malaysian Bahasa Melayu') {
    return [
      'Slot ni dah disimpan sementara, boss! Berikut adalah butiran tempahan anda:',
      '',
      `• *Nama:* ${card.customerName}`,
      `• *No. Telefon:* ${card.customerPhone}`,
      `• *Kenderaan:* ${card.vehicleModel}`,
      `• *Pakej:* ${card.serviceName} (${priceLine})`,
      `• *Tarikh & Masa:* ${card.slotStartLocal}`,
      '',
      ...(hasValidDepositLink
        ? [
            'Untuk sahkan tempahan anda, sila lengkapkan bayaran deposit di pautan bawah (tempahan belum confirm sepenuhnya sehingga deposit diterima):',
            card.depositLink!,
          ]
        : [
            'Tempahan anda kini berstatus sementara. Pihak studio akan berkongsi maklumat pengesahan atau bayaran deposit rasmi jika diperlukan.',
          ]),
      '',
      'Beritahu saya jika ada apa-apa perubahan atau soalan ya! 🚗✨',
    ].join('\n');
  }

  if (lang === 'Simplified Chinese' || lang === 'Traditional Chinese') {
    return [
      '已为您暂时保留该预约时段，以下是您的预约详情：',
      '',
      `• *姓名：* ${card.customerName}`,
      `• *联系电话：* ${card.customerPhone}`,
      `• *车型：* ${card.vehicleModel}`,
      `• *配套：* ${card.serviceName} (${priceLine})`,
      `• *日期与时间：* ${card.slotStartLocal}`,
      '',
      ...(hasValidDepositLink
        ? [
            '请通过下方订金链接完成确认（收到订金前预约为暂时保留状态）：',
            card.depositLink!,
          ]
        : ['您的预约目前为暂时保留状态，门店团队将直接向您发送正式确认或订金详情。']),
    ].join('\n');
  }

  if (lang === 'Tamil') {
    return [
      'உங்கள் நேர ஸ்லாட் தற்காலிகமாக முன்பதிவு செய்யப்பட்டுள்ளது, பாஸ்! விவரங்கள் இதோ:',
      '',
      `• *பெயர்:* ${card.customerName}`,
      `• *தொலைபேசி எண்:* ${card.customerPhone}`,
      `• *வாகனம்:* ${card.vehicleModel}`,
      `• *தொகுப்பு:* ${card.serviceName} (${priceLine})`,
      `• *தேதி & நேரம்:* ${card.slotStartLocal}`,
      '',
      ...(hasValidDepositLink
        ? [
            'முன்பதிவை உறுதிப்படுத்த கீழே உள்ள முன்பணம் (Deposit) இணைப்பைப் பயன்படுத்தவும்:',
            card.depositLink!,
          ]
        : ['உங்கள் முன்பதிவு தற்காலிகமாகப் பதிவு செய்யப்பட்டுள்ளது. அதிகாரப்பூர்வ உறுதிப்படுத்தல் விவரங்களை எங்கள் குழு விரைவில் பகிரும்.']),
    ].join('\n');
  }

  return [
    'Your slot has been reserved tentatively, boss! Here are your booking details:',
    '',
    `• *Name:* ${card.customerName}`,
    `• *Phone Number:* ${card.customerPhone}`,
    `• *Vehicle:* ${card.vehicleModel}`,
    `• *Package:* ${card.serviceName} (${priceLine})`,
    `• *Date & Time:* ${card.slotStartLocal}`,
    '',
    ...(hasValidDepositLink
      ? [
          'Please use the deposit link below to confirm your appointment (your slot remains tentative until the deposit is received):',
          card.depositLink!,
        ]
      : [
          'Your slot is currently reserved tentatively. Our studio team will share the official confirmation or deposit details with you directly if required.',
        ]),
    '',
    'Feel free to ask if you need any help or updates! 🚗✨',
  ].join('\n');
}

function sanitizeCustomerInput(text: string): string {
  return String(text ?? '')
    .replace(
      /\b(?:nigg(?:a|er|as|ers)|f+u+c+k+\w*|m+o+t+h+e+r+f+u+c+k+\w*|s+h+i+t+\w*|b+i+t+c+h+\w*|c+u+n+t+\w*|a+s+s+h+o+l+e+\w*|b+a+s+t+a+r+d+\w*|p+u+k+i+m+a+k+\w*|l+a+n+c+a+u+\w*|k+i+m+a+k+\w*|s+o+h+a+i+\w*)\b/gi,
      ''
    )
    .replace(/\s{2,}/g, ' ')
    .trim();
}

function sanitizeOutboundWhatsAppText(text: string): string {
  const cleanedLines = String(text ?? '')
    .split('\n')
    .map((line) => {
      const trimmedRight = line.replace(/\s+$/g, '');
      if (!/[—–]/.test(trimmedRight)) return trimmedRight;
      // In bullet/numbered items, use clean pipe separators; in prose, use structured colons/commas
      if (/^\s*(?:\*\d+\.|\d+\.|•|-|\*)\s*/.test(trimmedRight)) {
        return trimmedRight.replace(/\s*[—–]\s*/g, ' | ');
      }
      return trimmedRight
        .replace(/\s*[—–]\s*(?=(?:MYR|RM|USD|\$|\d))/gi, ': ')
        .replace(/\s*[—–]\s*/g, ', ')
        .replace(/[—–]+/g, '-');
    });

  return cleanedLines
    .join('\n')
    .replace(/https?:\/\/(?:www\.)?example\.(?:com|org|net)(?:\/[^\s)]*)?/gi, '[official payment link from studio]')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

async function executeConciergeTurn(input: {
  phoneNumberId: string;
  customerId: string;
  contact: InboundContact;
  rawText: string;
  latestText: string;
  latestMessageId?: string | null;
  images: ImageInput[];
  photoSent: boolean;
  audioText?: string | null;
  env: Env;
  ctx?: ExecutionContext;
  deadlineMs?: number;
}): Promise<void> {
  const {
    phoneNumberId,
    customerId,
    contact,
    rawText,
    latestText,
    latestMessageId = null,
    images,
    photoSent,
    audioText = null,
    env,
    ctx,
    deadlineMs = Date.now() + WORKER_DEADLINE_BUDGET_MS,
  } = input;

  const { tenant, demoCode, cleanedText, isReset, isBareDemoOrReset } = await resolveTenant(
    phoneNumberId,
    customerId,
    rawText,
    env
  );
  const conversation = await resolveOrCreateConversation(
    tenant.id,
    customerId,
    isReset,
    Boolean(demoCode),
    env
  );

  // Respect active 4-hour human-takeover pause unless user explicitly sent RESET or DEMO <CODE>
  if (
    conversation.ai_paused_until &&
    new Date(conversation.ai_paused_until).getTime() > Date.now() &&
    !isReset &&
    !demoCode
  ) {
    log('info', 'turn_skipped_ai_paused', {
      customer: maskPii(customerId),
      pausedUntil: conversation.ai_paused_until,
    });
    return;
  }

  const [services, customerProfile, activeBookings] = await Promise.all([
    dbSelect<Service>(env, `services?tenant_id=eq.${uuid(tenant.id)}&order=base_price.asc`),
    resolveCustomerProfile(tenant.id, customerId, contact, env),
    dbSelect<BookingRow>(
      env,
      `bookings?tenant_id=eq.${uuid(tenant.id)}&customer_id=eq.${pgEq(customerId)}&slot_end=gte.${encodeURIComponent(new Date(Date.now() - 60 * 60 * 1000).toISOString())}&order=slot_start.asc&limit=5`
    ).catch(() => []),
  ]);

  const history: ChatTurn[] = Array.isArray(conversation.history_json)
    ? conversation.history_json.filter(
        (t) =>
          t &&
          (t.role === 'user' || t.role === 'model') &&
          typeof t.text === 'string' &&
          t.text.trim().length > 0
      )
    : [];
  const isFirstOpening = history.length === 0;
  const language = detectLanguage(cleanedText, history);

  const state: RuntimeTurnState = {
    quoted: false,
    booked: false,
    escalated: false,
    bookingSummary: null,
    menuServiceIds: [],
    audioText,
  };

  const params: ConciergeParams = {
    tenant,
    conversation,
    customerProfile,
    activeBookings,
    services,
    history,
    userText: sanitizeCustomerInput(cleanedText),
    latestText: sanitizeCustomerInput(latestText),
    images,
    photoSent,
    language,
    isFirstOpening,
    isBareDemoOrReset,
    inboundPhone: contact.phoneNumber,
    env,
    state,
  };

  if (latestMessageId) {
    const typingPromise = sendWhatsAppTypingIndicator(phoneNumberId, latestMessageId, env);
    if (ctx) ctx.waitUntil(typingPromise);
    else void typingPromise;
  }

  let replyText = await runUnifiedGeminiEngine(params, deadlineMs);

  // Deterministic booking confirmation card override when a booking was created/updated in this turn
  if (state.booked && state.bookingSummary) {
    replyText = formatBookingConfirmationCard(state.bookingSummary, language);
  }

  replyText = sanitizeOutboundWhatsAppText(replyText);

  await sendWhatsAppText(phoneNumberId, customerId, replyText, env);

  const nextLeadStatus = state.escalated
    ? 'escalated'
    : state.booked
      ? 'booking_pending'
      : state.quoted && conversation.lead_status === 'new'
        ? 'quoted'
        : conversation.lead_status;

  // Re-fetch latest history_json before saving so consecutive overlapping turns never clobber context
  const latestConvRows = await dbSelect<{ history_json?: unknown }>(
    env,
    `conversations?id=eq.${uuid(conversation.id)}&tenant_id=eq.${uuid(tenant.id)}&limit=1`
  ).catch(() => []);
  const latestHistory: ChatTurn[] =
    latestConvRows.length > 0 && Array.isArray(latestConvRows[0].history_json)
      ? (latestConvRows[0].history_json as ChatTurn[]).filter(
          (t) =>
            t &&
            (t.role === 'user' || t.role === 'model') &&
            typeof t.text === 'string' &&
            t.text.trim().length > 0
        )
      : history;

  const nextTurns: ChatTurn[] = [
    ...latestHistory,
    { role: 'user', text: cleanedText },
    {
      role: 'model',
      text: replyText,
      ...(state.menuServiceIds.length > 0 ? { menu_service_ids: state.menuServiceIds } : {}),
    },
  ];
  const updatedHistory: ChatTurn[] = nextTurns.slice(-24);

  await dbPatch(
    env,
    `conversations?id=eq.${uuid(conversation.id)}&tenant_id=eq.${uuid(tenant.id)}`,
    {
      history_json: updatedHistory,
      lead_status: nextLeadStatus,
      last_message_at: new Date().toISOString(),
    }
  );
}

// ============================================================================
// 11. UNIFIED SINGLE-PROVIDER GOOGLE GEMINI ENGINE (TEXT + VISION + ASR + TOOLS)
// ============================================================================

function getGeminiModelCandidates(env: Env): string[] {
  const configuredPrimary = String(env.GEMINI_MODEL ?? '').trim();
  const configuredFallback = String(env.GEMINI_FALLBACK_MODEL ?? '').trim();
  // Keep sub-second Flash-Lite first so interactive WhatsApp turns never hit 15s+ reasoning stalls
  const ordered = /^gemini-3\.8-flash/i.test(configuredPrimary)
    ? [
        DEFAULT_GEMINI_MODEL,
        configuredPrimary,
        configuredFallback,
        LEGACY_GEMINI_MODEL,
      ]
    : [
        configuredPrimary,
        DEFAULT_GEMINI_MODEL,
        configuredFallback,
        SECONDARY_GEMINI_MODEL,
        LEGACY_GEMINI_MODEL,
      ];
  return Array.from(
    new Set(ordered.filter((m) => Boolean(m) && !/hydrogen/i.test(m)))
  );
}

function dedupeRepetitiveHistory(history: ChatTurn[]): ChatTurn[] {
  const cleaned: ChatTurn[] = [];
  for (const turn of history) {
    const text = String(turn.text ?? '').trim();
    if (!text) continue;
    const role = turn.role === 'model' ? 'model' : 'user';
    const prev = cleaned[cleaned.length - 1];
    if (prev && prev.role === role) {
      if (prev.text === text) continue;
      prev.text = `${prev.text}\n${text}`;
      if (Array.isArray(turn.menu_service_ids) && turn.menu_service_ids.length > 0) {
        prev.menu_service_ids = turn.menu_service_ids;
      }
      continue;
    }
    cleaned.push({
      role,
      text,
      ...(Array.isArray(turn.menu_service_ids) ? { menu_service_ids: turn.menu_service_ids } : {}),
    });
  }
  return cleaned;
}

function extractGeminiVisibleText(parts: Obj[]): string {
  return parts
    .filter((pt) => !pt.thought && typeof pt.text === 'string')
    .map((pt) => str(pt.text))
    .join('')
    .trim();
}

function buildGeminiGenerationConfig(modelName: string, maxOutputTokens = 2048): Obj {
  const cfg: Obj = {
    temperature: 0.1,
    maxOutputTokens,
  };
  // Use MINIMAL thinking on 3.5-flash-lite / 3.6-flash / 3.1-flash-lite for sub-second latency;
  // use LOW on 3.8-flash and Gemini 4.x (which do not accept MINIMAL).
  if (/^gemini-3\.(?:1|5|6)-flash/i.test(modelName)) {
    cfg.thinkingConfig = { thinkingLevel: 'MINIMAL' };
  } else if (/^gemini-[34]/i.test(modelName)) {
    cfg.thinkingConfig = { thinkingLevel: 'LOW' };
  }
  return cfg;
}

const GEMINI_SAFETY_SETTINGS = [
  { category: 'HARM_CATEGORY_HATE_SPEECH', threshold: 'BLOCK_ONLY_HIGH' },
  { category: 'HARM_CATEGORY_HARASSMENT', threshold: 'BLOCK_ONLY_HIGH' },
  { category: 'HARM_CATEGORY_SEXUALLY_EXPLICIT', threshold: 'BLOCK_ONLY_HIGH' },
  { category: 'HARM_CATEGORY_DANGEROUS_CONTENT', threshold: 'BLOCK_ONLY_HIGH' },
];

async function transcribeAudioWithGemini(
  audioBytes: ArrayBuffer,
  mimeType: string,
  env: Env,
  deadlineMs = Date.now() + WORKER_DEADLINE_BUDGET_MS
): Promise<string | null> {
  if (!env.GEMINI_API_KEY || audioBytes.byteLength === 0) return null;
  const cleanMime = String(mimeType ?? '').split(';')[0].trim() || 'audio/ogg';
  const audioBase64 = arrayBufferToBase64(audioBytes);
  const candidates = getGeminiModelCandidates(env);

  for (const geminiModel of candidates) {
    if (isModelCoolingDown(geminiModel)) continue;
    if (remainingBudgetMs(deadlineMs, 6_000) < 1_500) break;
    try {
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(geminiModel)}:generateContent?key=${encodeURIComponent(env.GEMINI_API_KEY)}`;
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [
            {
              role: 'user',
              parts: [
                {
                  inlineData: {
                    mimeType: cleanMime,
                    data: audioBase64,
                  },
                },
                {
                  text: 'Transcribe this customer WhatsApp voice note verbatim in its original spoken language (Malaysian English, Manglish, Bahasa Melayu, Mandarin, Cantonese, or Tamil). Output ONLY the transcription text with no commentary.',
                },
              ],
            },
          ],
          generationConfig: {
            temperature: 0,
            maxOutputTokens: 400,
            ...(/^gemini-3\.(?:1|5|6)-flash/i.test(geminiModel)
              ? { thinkingConfig: { thinkingLevel: 'MINIMAL' } }
              : /^gemini-[34]/i.test(geminiModel)
                ? { thinkingConfig: { thinkingLevel: 'LOW' } }
                : {}),
          },
          safetySettings: GEMINI_SAFETY_SETTINGS,
        }),
        signal: boundedTimeoutSignal(5500, deadlineMs, 6000),
      });
      if (res.ok) {
        const json = (await res.json()) as Obj;
        const cand = obj(arr(json.candidates)[0]);
        const parts = arr(obj(cand?.content)?.parts)
          .map((pt) => obj(pt))
          .filter((pt): pt is Obj => Boolean(pt));
        const text = extractGeminiVisibleText(parts);
        if (text) return text;
      } else {
        setModelCooldown(geminiModel, res.status === 429 ? 30_000 : 15_000);
      }
    } catch (err) {
      log('warn', 'gemini_asr_exception', {
        geminiModel,
        error: redactSecrets(err instanceof Error ? err.message : String(err), env),
      });
    }
  }

  return null;
}

async function runUnifiedGeminiEngine(
  p: ConciergeParams,
  deadlineMs = Date.now() + WORKER_DEADLINE_BUDGET_MS
): Promise<string> {
  if (!p.env.GEMINI_API_KEY) {
    log('error', 'missing_gemini_api_key', { tenantId: p.tenant.id });
    return SYSTEM_COPY[p.language].transientOutage;
  }

  const staticSystemPrompt = buildSystemPrompt(p.tenant, p.services);
  const runtimeContextBlock = buildRuntimeContext(p);
  const decls = getGeminiFunctionDeclarations();

  const cleanHistory = dedupeRepetitiveHistory(p.history);
  const contents: Array<{ role: 'user' | 'model'; parts: Obj[] }> = cleanHistory.map((turn) => ({
    role: turn.role === 'model' ? 'model' : 'user',
    parts: [{ text: String(turn.text ?? '') }],
  }));

  const userParts: Obj[] = [];
  for (const img of p.images) {
    userParts.push({ inlineData: { mimeType: img.mimeType, data: img.base64 } });
  }
  userParts.push({
    text: `${p.userText || 'Please assist me.'}\n\n${runtimeContextBlock}`,
  });

  if (contents.length > 0 && contents[contents.length - 1].role === 'user') {
    contents[contents.length - 1].parts.push(...userParts);
  } else {
    contents.push({ role: 'user', parts: userParts });
  }

  const allCandidates = getGeminiModelCandidates(p.env);
  let lastModelUsed: string | null = null;

  const sanitizeContentsForModel = (
    rawContents: Array<{ role: 'user' | 'model'; parts: Obj[] }>,
    stripThoughtsAndSignatures: boolean
  ): Array<{ role: 'user' | 'model'; parts: Obj[] }> => {
    if (!stripThoughtsAndSignatures) return rawContents;
    return rawContents.map((msg) => {
      if (msg.role !== 'model') return msg;
      const cleanedParts = msg.parts
        .filter((pt) => !pt.thought)
        .map((pt) => {
          const copy: Obj = { ...pt };
          delete copy.thoughtSignature;
          delete copy.thought_signature;
          return copy;
        });
      return { role: 'model', parts: cleanedParts.length > 0 ? cleanedParts : msg.parts };
    });
  };

  const MAX_STEPS = 5;
  const geminiHardStopMs = Math.min(deadlineMs, Date.now() + GEMINI_STOP_BUDGET_MS);

  for (let step = 0; step < MAX_STEPS; step++) {
    if (remainingBudgetMs(geminiHardStopMs, 1_500) < 1_500) {
      log('warn', 'gemini_deadline_guard_triggered', {
        step,
        tenantId: p.tenant.id,
        customer: maskPii(p.conversation.customer_id),
      });
      break;
    }

    let modelContent: Obj | null = null;
    const activeCandidates = allCandidates.filter((m) => !isModelCoolingDown(m));
    const candidatesToTry = activeCandidates.length > 0 ? activeCandidates : allCandidates;
    const isFinalSynthesisStep = step === MAX_STEPS - 1;

    for (let idx = 0; idx < candidatesToTry.length; idx++) {
      const modelName = candidatesToTry[idx];
      const remForCall = remainingBudgetMs(geminiHardStopMs, 1_200);
      if (remForCall < 1_500) break;

      const switchedMidTurn = Boolean(lastModelUsed && lastModelUsed !== modelName);
      const payloadContents = sanitizeContentsForModel(contents, switchedMidTurn);
      const perAttemptCapMs = idx === 0 ? 6_500 : 5_000;

      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modelName)}:generateContent?key=${encodeURIComponent(p.env.GEMINI_API_KEY)}`;
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: staticSystemPrompt }] },
            contents: payloadContents,
            ...(isFinalSynthesisStep ? {} : { tools: [{ functionDeclarations: decls }] }),
            generationConfig: buildGeminiGenerationConfig(modelName, 2048),
            safetySettings: GEMINI_SAFETY_SETTINGS,
          }),
          signal: boundedTimeoutSignal(perAttemptCapMs, geminiHardStopMs, 1_000),
        });

        if (res.ok) {
          const json = (await res.json()) as Obj;
          const cand = obj(arr(json.candidates)[0]);
          const content = obj(cand?.content);
          const rawParts = arr(content?.parts)
            .map((pt) => obj(pt))
            .filter((pt): pt is Obj => Boolean(pt));

          // Ensure candidate actually produced a functionCall or visible non-thought text
          const hasFnCall = rawParts.some((pt) => Boolean(obj(pt.functionCall)));
          const visiblePreview = extractGeminiVisibleText(rawParts);
          if (content && (hasFnCall || visiblePreview.length > 0)) {
            modelContent = content;
            lastModelUsed = modelName;
            break;
          }

          log('warn', 'gemini_empty_candidate_retry', {
            modelName,
            finishReason: str(cand?.finishReason),
          });
        } else {
          const errText = await res.text().catch(() => '');
          const isRetryable = res.status === 429 || res.status >= 500;
          setModelCooldown(modelName, isRetryable ? 25_000 : 120_000);
          log('warn', 'gemini_http_failover', {
            modelName,
            status: res.status,
            detail: redactSecrets(errText.slice(0, 240), p.env),
          });
        }
      } catch (err) {
        setModelCooldown(modelName, 20_000);
        log('warn', 'gemini_timeout_failover', {
          modelName,
          error: redactSecrets(err instanceof Error ? err.message : String(err), p.env),
        });
      }
    }

    if (!modelContent) break;

    // Preserve raw parts (including `thoughtSignature` / `thought` parts) for Gemini 3.x tool turns
    const parts = arr(modelContent.parts)
      .map((pt) => obj(pt))
      .filter((pt): pt is Obj => Boolean(pt));
    contents.push({ role: 'model', parts });

    const fnCalls = parts.filter((pt) => obj(pt.functionCall));
    if (fnCalls.length > 0 && !isFinalSynthesisStep) {
      const fnResponses: Obj[] = [];
      for (const fcPart of fnCalls) {
        const fc = obj(fcPart.functionCall)!;
        const fnName = str(fc.name);
        const fnArgs = obj(fc.args) || {};
        const result = await executeToolCall(fnName, fnArgs, p);
        fnResponses.push({
          functionResponse: { name: fnName, response: { result } },
        });
      }
      contents.push({ role: 'user', parts: fnResponses });
      continue;
    }

    const visibleText = extractGeminiVisibleText(parts);
    if (visibleText) return visibleText;
  }

  log('error', 'gemini_all_candidates_exhausted', {
    tenantId: p.tenant.id,
    customer: maskPii(p.conversation.customer_id),
    language: p.language,
  });
  return SYSTEM_COPY[p.language].transientOutage;
}

// ============================================================================
// 12. WHATSAPP CLOUD API MEDIA DOWNLOAD & OUTBOUND SEND
// ============================================================================

function graphApiBase(env: Env): string {
  return (String(env.GRAPH_API_BASE_URL ?? '').trim() || 'https://graph.facebook.com/v21.0').replace(
    /\/$/,
    ''
  );
}

/**
 * SSRF protection: ensure Meta media download URLs use HTTPS and belong to Meta CDN domains
 * before attaching the WhatsApp Bearer token.
 */
function isAllowedMetaMediaUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    return (
      host.endsWith('.fbsbx.com') ||
      host.endsWith('.fbcdn.net') ||
      host.endsWith('.whatsapp.net') ||
      host.endsWith('.facebook.com')
    );
  } catch {
    return false;
  }
}

async function downloadWhatsAppMedia(
  mediaId: string,
  env: Env
): Promise<{ bytes: ArrayBuffer; mimeType: string } | null> {
  try {
    const graphBase = graphApiBase(env);
    const metaRes = await fetch(`${graphBase}/${encodeURIComponent(mediaId)}`, {
      headers: { Authorization: `Bearer ${env.WHATSAPP_ACCESS_TOKEN}` },
      signal: AbortSignal.timeout(5000),
    });
    if (!metaRes.ok) return null;
    const meta = (await metaRes.json()) as { url?: string; mime_type?: string };
    if (!meta.url || !isAllowedMetaMediaUrl(meta.url)) {
      log('warn', 'whatsapp_media_url_blocked', { hasUrl: Boolean(meta.url) });
      return null;
    }

    const fileRes = await fetch(meta.url, {
      headers: { Authorization: `Bearer ${env.WHATSAPP_ACCESS_TOKEN}` },
      signal: AbortSignal.timeout(6500),
    });
    if (!fileRes.ok) return null;

    return {
      bytes: await fileRes.arrayBuffer(),
      mimeType: meta.mime_type || 'image/jpeg',
    };
  } catch {
    return null;
  }
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

async function sendWhatsAppTypingIndicator(
  phoneNumberId: string,
  inboundMessageId: string,
  env: Env
): Promise<void> {
  if (!phoneNumberId || !inboundMessageId || !env.WHATSAPP_ACCESS_TOKEN) return;
  try {
    const graphBase = graphApiBase(env);
    const res = await fetch(`${graphBase}/${encodeURIComponent(phoneNumberId)}/messages`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.WHATSAPP_ACCESS_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        messaging_product: 'whatsapp',
        status: 'read',
        message_id: inboundMessageId,
        typing_indicator: {
          type: 'text',
        },
      }),
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) {
      log('warn', 'whatsapp_typing_indicator_non_ok', { status: res.status });
    }
  } catch (err) {
    log('warn', 'whatsapp_typing_indicator_error', {
      error: redactSecrets(err instanceof Error ? err.message : String(err), env),
    });
  }
}

async function sendWhatsAppText(
  phoneNumberId: string,
  to: string,
  body: string,
  env: Env
): Promise<void> {
  const graphBase = graphApiBase(env);
  const res = await fetch(`${graphBase}/${encodeURIComponent(phoneNumberId)}/messages`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${env.WHATSAPP_ACCESS_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      messaging_product: 'whatsapp',
      recipient_type: 'individual',
      to,
      type: 'text',
      text: { body },
    }),
    signal: AbortSignal.timeout(6500),
  });
  if (!res.ok) {
    log('error', 'whatsapp_send_failed', { status: res.status });
  }
}
