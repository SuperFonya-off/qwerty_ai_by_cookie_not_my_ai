'use strict';

/**
 * Qwerty 1.7 — AI Chat Backend Server (cook1e AI)
 * ============================================================
 * Полностью автономный сервер без сторонних npm-зависимостей.
 * Для работы нужен только Node.js (18+) и два файла: server.js + index.html.
 *
 * Как работает авто-определение создателя (БЕЗ паролей, БЕЗ ключей, БЕЗ IP):
 * 1. Браузеры из соображений приватности НЕ отдают сайтам серийный номер ПК
 *    или MAC-адрес (любой JS-"отпечаток" устройства легко подделать).
 * 2. Поэтому при первом запуске сервер создаёт случайную одноразовую ссылку
 *    привязки (256 бит) и печатает её ТОЛЬКО в приватной консоли / Render Logs.
 * 3. Ты один раз открываешь эту ссылку со своего устройства и жмёшь «Привязать».
 *    Ссылка мгновенно сгорает, а сервер выдаёт твоему браузеру секретный
 *    256-битный маркер устройства в защищённой куке HttpOnly + SameSite=Strict
 *    (+ Secure на HTTPS). На сервере хранится ТОЛЬКО SHA-256 хеш этого маркера.
 * 4. Дальше вход в «Админ» происходит автоматически на любом IP / с любым VPN.
 *    Подделать 256-битный маркер, прочитать его из JS или украсть через репозиторий
 *    невозможно. Дополнительные устройства (телефон, второй ПК) привязываются
 *    из самой админ-панели через временную 10-минутную одноразовую ссылку.
 *
 * Строгая приватность:
 * - Сервер НЕ логирует и НЕ хранит чаты пользователей на диске (в админ-панели доступа к чатам нет).
 * - Для защиты API-ключей запросы к ИИ проходят через /api/chat только транзитом в памяти.
 * - Онлайн-счётчик — это только число открытых SSE-соединений (без IP и ID).
 *
 * Переменные окружения (на Render.com задаются в разделе Environment):
 *   PORT                — порт сервера (по умолчанию 3000)
 *   ADMIN_STATE_PATH    — путь к JSON-файлу сохранения настроек и привязок устройств
 *   GEMINI_API_KEY      — общий Gemini API-ключ (или GEMINI_API_KEYS через запятую)
 *   GEMINI_KEYS_LITE    — (необяз.) отдельные ключи для Lite через запятую
 *   GEMINI_KEYS_CLASSIC — (необяз.) отдельные ключи для Classic через запятую
 *   GEMINI_KEYS_PRO     — (необяз.) отдельные ключи для Pro через запятую
 *   GEMINI_KEYS_ULTRA   — (необяз.) отдельные ключи для Ultra через запятую
 *   COHERE_API_KEY      — ключ Cohere для Nova (или COHERE_API_KEYS через запятую)
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

// ===========================
// КОНФИГУРАЦИЯ СЕРВЕРА
// ===========================
const APP_VERSION = '1.7';
const PORT = Math.max(1, Math.min(65535, Number(process.env.PORT) || 3000));
const HOST = '0.0.0.0';
const INDEX_PATH = path.join(__dirname, 'index.html');
const IS_RENDER = Boolean(
    process.env.RENDER ||
    process.env.RENDER_EXTERNAL_URL ||
    process.env.RENDER_SERVICE_ID
);
const STATE_PATH = process.env.ADMIN_STATE_PATH
    ? path.resolve(process.env.ADMIN_STATE_PATH)
    : path.join(os.tmpdir(), 'qwerty_ai_v17_state.json');

// Параметры привязки устройств и защиты от флуда
const DEVICE_COOKIE_NAME = 'qwerty_creator_dev';
const DEVICE_COOKIE_MAX_AGE_SEC = 400 * 24 * 60 * 60; // 400 дней (лимит браузеров), продлевается при каждом визите
const INITIAL_CLAIM_TTL_MS = 24 * 60 * 60 * 1000;     // 24 часа на первичную ссылку в логах
const INVITE_CLAIM_TTL_MS = 10 * 60 * 1000;           // 10 минут на ссылку для доп. устройства
const REISSUE_COOLDOWN_MS = 10 * 60 * 1000;           // защита от спама в логах при перевыпуске ссылки
const MAX_BOUND_DEVICES = 10;                         // макс. количество привязанных устройств создателя
const MAX_PENDING_CLAIMS = 20;                        // лимит активных одноразовых ссылок
const MAX_BODY_BYTES = 64 * 1024;                     // 64 КБ макс. размер тела запроса
const MAX_SSE_CLIENTS = 2000;                         // защита памяти на SSE-потоках
const SSE_HEARTBEAT_MS = 25 * 1000;                   // keep-alive пинг для прокси Render.com
const LAST_SEEN_FLUSH_INTERVAL_MS = 5 * 60 * 1000;    // не дёргать диск чаще раза в 5 минут на lastSeenAt

// Ограничитель попыток для /api/admin/claim (соль только в памяти, IP не хранится и не логируется)
const CLAIM_RATE_WINDOW_MS = 5 * 60 * 1000;
const CLAIM_RATE_MAX_FAILS = 12;
const EPHEMERAL_RATE_SALT = crypto.randomBytes(16);

const VALID_MODELS = ['lite', 'classic', 'pro', 'ultra', 'nova'];
const VALID_WINTER_MODES = ['auto', 'force_on', 'force_off'];
const VALID_BANNER_LEVELS = ['info', 'success', 'warning', 'danger'];
const VALID_TOOLS = ['code', 'doc', 'presentation', 'chart', 'ui', 'translate', 'ideas'];

// Параметры безопасного прокси /api/chat (ключи берутся только из process.env)
const MAX_CHAT_BODY_BYTES = 16 * 1024 * 1024; // 16 МБ (для картинок и кадров видео)
const MAX_CHAT_HISTORY = 20;
const MAX_CHAT_ATTACHMENTS = 30;
const CHAT_TIMEOUT_MS = 90 * 1000;

const SERVER_MODELS_CONFIG = {
    lite: {
        name: 'Lite', provider: 'gemini',
        apiModel: 'gemini-3.5-flash-lite', fallbackModels: [],
        envSpecific: 'GEMINI_KEYS_LITE', envCommon: ['GEMINI_API_KEYS', 'GEMINI_API_KEY']
    },
    classic: {
        name: 'Classic', provider: 'gemini',
        apiModel: 'gemini-3.8-flash', fallbackModels: ['gemini-3.5-flash-lite'],
        envSpecific: 'GEMINI_KEYS_CLASSIC', envCommon: ['GEMINI_API_KEYS', 'GEMINI_API_KEY']
    },
    pro: {
        name: 'Pro', provider: 'gemini',
        apiModel: 'gemini-4-helium', fallbackModels: ['gemini-3.5-flash-lite'],
        envSpecific: 'GEMINI_KEYS_PRO', envCommon: ['GEMINI_API_KEYS', 'GEMINI_API_KEY']
    },
    ultra: {
        name: 'Ultra', provider: 'gemini',
        apiModel: 'gemini-4-carbon', fallbackModels: ['gemini-4-hydrogen', 'gemini-3.5-flash-lite'],
        envSpecific: 'GEMINI_KEYS_ULTRA', envCommon: ['GEMINI_API_KEYS', 'GEMINI_API_KEY']
    },
    nova: {
        name: 'Nova', provider: 'cohere',
        apiModel: 'command-a-03-2025', fallbackModels: ['command-r-plus-08-2024', 'command-r-08-2024'],
        envSpecific: 'COHERE_API_KEYS', envCommon: ['COHERE_API_KEY']
    }
};

function parseEnvKeyList(rawValue) {
    return String(rawValue || '')
        .split(/[\s,;]+/)
        .map(s => s.trim())
        .filter(Boolean);
}

function getModelApiKeys(modelKey) {
    const cfg = SERVER_MODELS_CONFIG[modelKey];
    if (!cfg) return [];
    const collected = [];
    const names = [cfg.envSpecific].concat(cfg.envCommon || []);
    for (const envName of names) {
        for (const k of parseEnvKeyList(process.env[envName])) {
            if (!collected.includes(k)) collected.push(k);
        }
    }
    return collected;
}

function sanitizeUpstreamError(message, keys) {
    let out = String(message || 'Ошибка провайдера');
    for (const k of (keys || [])) {
        if (k && k.length >= 8) {
            out = out.split(k).join('[скрыто]');
        }
    }
    return out.slice(0, 400);
}

/**
 * Приводит историю к строгому чередованию ролей user/model для Gemini:
 * отбрасывает ведущие сообщения model и склеивает подряд идущие реплики одной роли.
 */
function normalizeGeminiContents(history, attachmentParts) {
    const normalized = [];
    for (const m of history) {
        const role = m.role === 'user' ? 'user' : 'model';
        const text = (m.text || '').trim() || ' ';
        // Gemini требует, чтобы первое сообщение в диалоге было от user
        if (normalized.length === 0 && role === 'model') continue;
        const prev = normalized[normalized.length - 1];
        if (prev && prev.role === role) {
            prev.parts[0].text += `\n\n${text}`;
        } else {
            normalized.push({ role, parts: [{ text }] });
        }
    }
    if (!normalized.length) {
        normalized.push({ role: 'user', parts: [{ text: ' ' }] });
    }
    // Прикрепляем изображения/кадры к последнему сообщению пользователя
    if (attachmentParts && attachmentParts.length) {
        for (let i = normalized.length - 1; i >= 0; i--) {
            if (normalized[i].role === 'user') {
                normalized[i].parts.push(...attachmentParts);
                break;
            }
        }
    }
    return normalized;
}

async function callGeminiSingleServer({ apiModel, apiKey, systemPrompt, history, attachmentParts, temperature, signal }) {
    const contents = normalizeGeminiContents(history, attachmentParts);
    const body = {
        contents,
        generationConfig: {
            temperature,
            maxOutputTokens: 8192
        }
    };
    // Передаём systemInstruction только если текст не пуст (пустая строка вызывает HTTP 400)
    if (systemPrompt && systemPrompt.trim()) {
        body.systemInstruction = { parts: [{ text: systemPrompt.trim() }] };
    }
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(apiModel)}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
        throw new Error(data?.error?.message || `HTTP ${res.status}`);
    }
    const candidate = data?.candidates?.[0];
    const text = (candidate?.content?.parts || []).map(p => p.text || '').join('').trim();
    if (!text) {
        const blockReason = data?.promptFeedback?.blockReason || candidate?.finishReason;
        if (blockReason && blockReason !== 'STOP') {
            throw new Error(`Ответ заблокирован или прерван (${blockReason})`);
        }
        throw new Error('Пустой ответ от модели');
    }
    return text;
}

async function callCohereSingleServer({ apiModel, apiKey, systemPrompt, history, temperature, signal }) {
    const messages = [];
    // Передаём системное сообщение только если оно не пустое
    if (systemPrompt && systemPrompt.trim()) {
        messages.push({ role: 'system', content: systemPrompt.trim() });
    }
    for (const m of history) {
        messages.push({
            role: m.role === 'user' ? 'user' : 'assistant',
            content: (m.text || '').trim() || ' '
        });
    }
    const res = await fetch('https://api.cohere.com/v2/chat', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${apiKey}`
        },
        body: JSON.stringify({
            model: apiModel,
            messages,
            temperature: Math.min(1, temperature)
        }),
        signal
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
        const errDetail = data?.message || (typeof data?.error === 'string' ? data.error : data?.error?.message) || `HTTP ${res.status}`;
        throw new Error(errDetail);
    }
    const contentArr = data?.message?.content;
    const text = Array.isArray(contentArr)
        ? contentArr.map(c => c.text || '').join('').trim()
        : String(data?.text || '').trim();
    if (!text) throw new Error('Пустой ответ от модели');
    return text;
}

// ===========================
// СОСТОЯНИЕ И УПРАВЛЕНИЕ НАСТРОЙКАМИ
// ===========================
function createDefaultAdminConfig() {
    return {
        version: APP_VERSION,
        updatedAt: Date.now(),
        maintenance: {
            enabled: false,
            title: 'Технический перерыв',
            message: 'У Qwerty сейчас технический перерыв. Пожалуйста, подождите.',
            eta: ''
        },
        models: {
            lite: { enabled: true, note: '' },
            classic: { enabled: true, note: '' },
            pro: { enabled: true, note: '' },
            ultra: { enabled: true, note: '' },
            nova: { enabled: true, note: '' }
        },
        defaultModel: 'classic',
        winterMode: 'auto', // 'auto' | 'force_on' | 'force_off'
        banner: {
            enabled: false,
            text: '',
            level: 'info', // 'info' | 'success' | 'warning' | 'danger'
            id: 0
        },
        tools: {
            code: true,
            doc: true,
            presentation: true,
            chart: true,
            ui: true,
            translate: true,
            ideas: true
        },
        limits: {
            cooldownSec: 0,
            maxPromptChars: 12000,
            allowAttachments: true,
            readOnlyMode: false,
            readOnlyMessage: 'Отправка новых сообщений временно приостановлена.'
        },
        features: {
            allowSnowPlayground: true,
            allowVoice: true
        },
        globalSystemNote: ''
    };
}

let adminConfig = createDefaultAdminConfig();
let boundDevices = []; // Массив: { id, tokenHash, label, createdAt, lastSeenAt }
let lastStateFlushAt = 0;
let lastInitialReissueAt = 0;

// Активные одноразовые ссылки: tokenHash -> { kind: 'initial' | 'invite', expiresAt }
const pendingClaims = new Map();
// Кратковременные счётчики ошибок на /api/admin/claim: rateHash -> { count, resetAt }
const claimRateBuckets = new Map();
// Подключённые SSE-клиенты (только ссылки на response-объекты, без IP и ID)
const sseClients = new Set();

function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

function safeEqualHex(hexA, hexB) {
    if (typeof hexA !== 'string' || typeof hexB !== 'string' || hexA.length !== hexB.length) {
        return false;
    }
    try {
        const bufA = Buffer.from(hexA, 'hex');
        const bufB = Buffer.from(hexB, 'hex');
        if (bufA.length !== bufB.length || bufA.length === 0) return false;
        return crypto.timingSafeEqual(bufA, bufB);
    } catch {
        return false;
    }
}

function sanitizeString(value, maxLen, fallback = '') {
    if (typeof value !== 'string') return fallback;
    // Убираем управляющие символы, оставляя переносы строки и табуляцию
    return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, maxLen);
}

function clampNumber(value, min, max, fallback) {
    const n = Number(value);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, Math.round(n)));
}

function isPlainObject(val) {
    return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function mergeConfigPatch(base, patch) {
    const next = JSON.parse(JSON.stringify(base));
    if (!isPlainObject(patch)) return next;

    // 1. Технический перерыв
    if (isPlainObject(patch.maintenance)) {
        if (typeof patch.maintenance.enabled === 'boolean') {
            next.maintenance.enabled = patch.maintenance.enabled;
        }
        if (patch.maintenance.title !== undefined) {
            next.maintenance.title = sanitizeString(patch.maintenance.title, 100, 'Технический перерыв') || 'Технический перерыв';
        }
        if (patch.maintenance.message !== undefined) {
            next.maintenance.message = sanitizeString(patch.maintenance.message, 500, 'У Qwerty сейчас технический перерыв. Пожалуйста, подождите.')
                || 'У Qwerty сейчас технический перерыв. Пожалуйста, подождите.';
        }
        if (patch.maintenance.eta !== undefined) {
            next.maintenance.eta = sanitizeString(patch.maintenance.eta, 80, '');
        }
    }

    // 2. Модели Qwerty
    if (isPlainObject(patch.models)) {
        for (const modelId of VALID_MODELS) {
            const mp = patch.models[modelId];
            if (!isPlainObject(mp)) continue;
            if (typeof mp.enabled === 'boolean') {
                next.models[modelId].enabled = mp.enabled;
            }
            if (mp.note !== undefined) {
                next.models[modelId].note = sanitizeString(mp.note, 80, '');
            }
        }
    }

    if (typeof patch.defaultModel === 'string' && VALID_MODELS.includes(patch.defaultModel)) {
        next.defaultModel = patch.defaultModel;
    }

    // 3. Зимнее оформление у всех
    if (typeof patch.winterMode === 'string' && VALID_WINTER_MODES.includes(patch.winterMode)) {
        next.winterMode = patch.winterMode;
    }

    // 4. Глобальный баннер-объявление
    if (isPlainObject(patch.banner)) {
        const prevEnabled = base.banner.enabled;
        const prevText = base.banner.text;
        const prevLevel = base.banner.level;

        if (typeof patch.banner.enabled === 'boolean') {
            next.banner.enabled = patch.banner.enabled;
        }
        if (patch.banner.text !== undefined) {
            next.banner.text = sanitizeString(patch.banner.text, 280, '');
        }
        if (typeof patch.banner.level === 'string' && VALID_BANNER_LEVELS.includes(patch.banner.level)) {
            next.banner.level = patch.banner.level;
        }

        // Обновляем id баннера при изменении текста/уровня или повторном включении, чтобы игроки увидели новое объявление
        const changed = next.banner.text !== prevText || next.banner.level !== prevLevel || (!prevEnabled && next.banner.enabled);
        if (next.banner.enabled && next.banner.text && changed) {
            next.banner.id = Math.max(Date.now(), (Number(base.banner.id) || 0) + 1);
        }
    }

    // 5. Переключатели инструментов
    if (isPlainObject(patch.tools)) {
        for (const toolId of VALID_TOOLS) {
            if (typeof patch.tools[toolId] === 'boolean') {
                next.tools[toolId] = patch.tools[toolId];
            }
        }
    }

    // 6. Лимиты и режим только чтение
    if (isPlainObject(patch.limits)) {
        if (patch.limits.cooldownSec !== undefined) {
            next.limits.cooldownSec = clampNumber(patch.limits.cooldownSec, 0, 60, base.limits.cooldownSec);
        }
        if (patch.limits.maxPromptChars !== undefined) {
            next.limits.maxPromptChars = clampNumber(patch.limits.maxPromptChars, 200, 50000, base.limits.maxPromptChars);
        }
        if (typeof patch.limits.allowAttachments === 'boolean') {
            next.limits.allowAttachments = patch.limits.allowAttachments;
        }
        if (typeof patch.limits.readOnlyMode === 'boolean') {
            next.limits.readOnlyMode = patch.limits.readOnlyMode;
        }
        if (patch.limits.readOnlyMessage !== undefined) {
            next.limits.readOnlyMessage = sanitizeString(patch.limits.readOnlyMessage, 240, 'Отправка новых сообщений временно приостановлена.')
                || 'Отправка новых сообщений временно приостановлена.';
        }
    }

    // 7. Прочие возможности (снежная площадка, голосовой ввод)
    if (isPlainObject(patch.features)) {
        if (typeof patch.features.allowSnowPlayground === 'boolean') {
            next.features.allowSnowPlayground = patch.features.allowSnowPlayground;
        }
        if (typeof patch.features.allowVoice === 'boolean') {
            next.features.allowVoice = patch.features.allowVoice;
        }
    }

    // 8. Публичная системная добавка
    if (patch.globalSystemNote !== undefined) {
        next.globalSystemNote = sanitizeString(patch.globalSystemNote, 600, '');
    }

    next.version = APP_VERSION;
    next.updatedAt = Date.now();
    return next;
}

// Загрузка и атомарное сохранение состояния (конфиг + только SHA-256 хеши устройств)
function loadStateFromDisk() {
    try {
        if (!fs.existsSync(STATE_PATH)) return;
        const raw = fs.readFileSync(STATE_PATH, 'utf8');
        const parsed = JSON.parse(raw);
        if (isPlainObject(parsed.adminConfig)) {
            adminConfig = mergeConfigPatch(createDefaultAdminConfig(), parsed.adminConfig);
        }
        if (Array.isArray(parsed.boundDevices)) {
            boundDevices = parsed.boundDevices
                .filter(d => d && typeof d.id === 'string' && typeof d.tokenHash === 'string' && /^[a-f0-9]{64}$/.test(d.tokenHash))
                .slice(0, MAX_BOUND_DEVICES)
                .map(d => ({
                    id: sanitizeString(d.id, 40, 'dev_' + crypto.randomBytes(4).toString('hex')),
                    tokenHash: d.tokenHash,
                    label: sanitizeString(d.label, 60, 'Устройство создателя') || 'Устройство создателя',
                    createdAt: Number(d.createdAt) || Date.now(),
                    lastSeenAt: Number(d.lastSeenAt) || Date.now()
                }));
        }
    } catch (err) {
        console.warn('[Qwerty 1.7] Не удалось загрузить файл состояния, используются значения по умолчанию:', err.message);
    }
}

function saveStateToDisk() {
    try {
        const dir = path.dirname(STATE_PATH);
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
        }
        const payload = JSON.stringify({
            version: APP_VERSION,
            adminConfig,
            boundDevices
        }, null, 2);
        // Атомарная запись через временный файл, чтобы сбой не повредил JSON
        const tmpPath = `${STATE_PATH}.${process.pid}.tmp`;
        fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tmpPath, STATE_PATH);
        lastStateFlushAt = Date.now();
    } catch (err) {
        console.warn('[Qwerty 1.7] Не удалось сохранить состояние на диск:', err.message);
    }
}

// ===========================
// ПРИВЯЗКА УСТРОЙСТВА СОЗДАТЕЛЯ (БЕЗ ПАРОЛЕЙ И КЛЮЧЕЙ)
// ===========================
function parseFriendlyDeviceLabel(userAgentRaw) {
    const ua = String(userAgentRaw || '');
    let osName = 'Устройство';
    if (/iPhone/i.test(ua)) osName = 'iPhone';
    else if (/iPad/i.test(ua)) osName = 'iPad';
    else if (/Android/i.test(ua)) osName = 'Android';
    else if (/Windows/i.test(ua)) osName = 'Windows';
    else if (/Mac OS X|Macintosh/i.test(ua)) osName = 'macOS';
    else if (/Linux/i.test(ua)) osName = 'Linux';

    let browserName = 'Браузер';
    if (/Edg\//i.test(ua)) browserName = 'Edge';
    else if (/OPR\/|Opera/i.test(ua)) browserName = 'Opera';
    else if (/YaBrowser/i.test(ua)) browserName = 'Яндекс';
    else if (/Firefox\//i.test(ua)) browserName = 'Firefox';
    else if (/Chrome\/|CriOS/i.test(ua)) browserName = 'Chrome';
    else if (/Safari\//i.test(ua)) browserName = 'Safari';

    return `${osName} · ${browserName}`;
}

function parseCookies(req) {
    const result = {};
    const raw = req.headers.cookie;
    if (!raw) return result;
    const parts = raw.split(';');
    for (const part of parts) {
        const eqIdx = part.indexOf('=');
        if (eqIdx === -1) continue;
        const name = part.slice(0, eqIdx).trim();
        const val = part.slice(eqIdx + 1).trim();
        if (!name) continue;
        try {
            result[name] = decodeURIComponent(val);
        } catch {
            result[name] = val;
        }
    }
    return result;
}

function isHttpsRequest(req) {
    if (req.socket && req.socket.encrypted) return true;
    const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    return forwardedProto === 'https';
}

function buildDeviceCookieHeader(rawToken, req) {
    const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
    return `${DEVICE_COOKIE_NAME}=${encodeURIComponent(rawToken)}; Path=/; Max-Age=${DEVICE_COOKIE_MAX_AGE_SEC}; HttpOnly; SameSite=Strict${secureFlag}`;
}

function buildClearDeviceCookieHeader(req) {
    const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
    return `${DEVICE_COOKIE_NAME}=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict${secureFlag}`;
}

function getAuthenticatedDevice(req) {
    const cookies = parseCookies(req);
    const rawToken = cookies[DEVICE_COOKIE_NAME];
    if (!rawToken || rawToken.length < 32 || rawToken.length > 128) return null;

    const candidateHash = sha256Hex(rawToken);
    for (const dev of boundDevices) {
        if (safeEqualHex(dev.tokenHash, candidateHash)) {
            const now = Date.now();
            dev.lastSeenAt = now;
            if (now - lastStateFlushAt > LAST_SEEN_FLUSH_INTERVAL_MS) {
                saveStateToDisk();
            }
            return dev;
        }
    }
    return null;
}

function sanitizeDeviceForClient(dev, currentDevId) {
    return {
        id: dev.id,
        label: dev.label,
        createdAt: dev.createdAt,
        lastSeenAt: dev.lastSeenAt,
        isCurrent: dev.id === currentDevId
    };
}

function getTrustedBaseUrl(req) {
    // На Render.com используем официальный RENDER_EXTERNAL_URL, если он задан
    const envUrl = String(process.env.RENDER_EXTERNAL_URL || '').trim().replace(/\/+$/, '');
    if (envUrl && /^https?:\/\//i.test(envUrl)) {
        return envUrl;
    }
    if (req) {
        const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
        // Защита от подмены заголовка Host (Host header injection)
        if (rawHost && /^[a-zA-Z0-9.:-]+$/.test(rawHost)) {
            const proto = isHttpsRequest(req) ? 'https' : 'http';
            return `${proto}://${rawHost}`;
        }
    }
    return `http://localhost:${PORT}`;
}

function cleanupExpiredClaims() {
    const now = Date.now();
    for (const [hash, rec] of pendingClaims.entries()) {
        if (rec.expiresAt <= now) {
            pendingClaims.delete(hash);
        }
    }
}

function createClaimToken(kind, ttlMs) {
    cleanupExpiredClaims();
    if (pendingClaims.size >= MAX_PENDING_CLAIMS) {
        const oldestKey = pendingClaims.keys().next().value;
        if (oldestKey) pendingClaims.delete(oldestKey);
    }
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = Date.now() + ttlMs;
    pendingClaims.set(tokenHash, { kind, expiresAt });
    return { rawToken, tokenHash, expiresAt };
}

function hasActiveInitialClaim() {
    cleanupExpiredClaims();
    for (const rec of pendingClaims.values()) {
        if (rec.kind === 'initial') return true;
    }
    return false;
}

function issueAndLogInitialClaimLink(reason = 'Первый запуск') {
    const now = Date.now();
    if (boundDevices.length > 0) return;
    if (hasActiveInitialClaim()) return;
    if (lastInitialReissueAt > 0 && now - lastInitialReissueAt < REISSUE_COOLDOWN_MS) return;

    lastInitialReissueAt = now;
    const { rawToken } = createClaimToken('initial', INITIAL_CLAIM_TTL_MS);
    const claimPath = `/api/admin/claim?t=${rawToken}`;
    const envUrl = String(process.env.RENDER_EXTERNAL_URL || '').trim().replace(/\/+$/, '');
    const fullUrl = envUrl ? `${envUrl}${claimPath}` : `http://localhost:${PORT}${claimPath}`;

    console.log('');
    console.log('===============================================================');
    console.log(`  [${reason}: привязка устройства создателя]`);
    console.log('  Паролей и ключей нет. Откройте эту одноразовую ссылку');
    console.log('  в своём браузере и нажмите «Привязать это устройство»:');
    console.log('');
    console.log(`  ${fullUrl}`);
    if (!envUrl && IS_RENDER) {
        console.log('');
        console.log(`  (Путь для домена Render.com: ${claimPath})`);
    }
    console.log('');
    console.log('  Ссылка сгорит сразу после использования (действует 24 часа).');
    console.log('===============================================================');
    console.log('');
}

function lookupClaim(rawToken) {
    if (typeof rawToken !== 'string' || rawToken.length < 24 || rawToken.length > 128) return null;
    cleanupExpiredClaims();
    const hash = sha256Hex(rawToken);
    for (const [storedHash, rec] of pendingClaims.entries()) {
        if (safeEqualHex(storedHash, hash)) {
            return { storedHash, rec };
        }
    }
    return null;
}

// Защита от CSRF на POST-запросах
function isSameOriginRequest(req) {
    const originHeader = req.headers.origin;
    const refererHeader = req.headers.referer;
    const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase();
    if (!expectedHost) return false;

    const checkUrl = originHeader || refererHeader;
    if (!checkUrl) {
        // Современные браузеры всегда передают Origin или Referer на POST.
        // Если заголовков нет (редкий случай), дополнительно полагаемся на SameSite=Strict cookie.
        return true;
    }
    try {
        const parsed = new URL(checkUrl);
        return parsed.host.toLowerCase() === expectedHost;
    } catch {
        return false;
    }
}

// Защита от подбора одноразовых ссылок (без сохранения IP в открытом виде или на диск)
function getEphemeralRateKey(req) {
    const addr = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'local').split(',')[0].trim();
    return crypto.createHmac('sha256', EPHEMERAL_RATE_SALT).update(addr).digest('hex').slice(0, 16);
}

function checkClaimRateLimit(key) {
    const now = Date.now();
    const rec = claimRateBuckets.get(key);
    if (!rec || rec.resetAt <= now) return { allowed: true, retrySec: 0 };
    if (rec.count >= CLAIM_RATE_MAX_FAILS) {
        return { allowed: false, retrySec: Math.ceil((rec.resetAt - now) / 1000) };
    }
    return { allowed: true, retrySec: 0 };
}

function registerClaimFailure(key) {
    const now = Date.now();
    const rec = claimRateBuckets.get(key);
    if (!rec || rec.resetAt <= now) {
        claimRateBuckets.set(key, { count: 1, resetAt: now + CLAIM_RATE_WINDOW_MS });
    } else {
        rec.count += 1;
    }
}

// Периодическая очистка просроченных записей в памяти
setInterval(() => {
    cleanupExpiredClaims();
    const now = Date.now();
    for (const [k, rec] of claimRateBuckets.entries()) {
        if (rec.resetAt <= now) claimRateBuckets.delete(k);
    }
}, 5 * 60 * 1000).unref();

// ===========================
// ВСПОМОГАТЕЛЬНЫЕ HTTP-ФУНКЦИИ
// ===========================
function escapeHtml(str) {
    return String(str || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function applyBaseSecurityHeaders(res) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'no-referrer');
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
    applyBaseSecurityHeaders(res);
    const body = JSON.stringify(data);
    res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Length': Buffer.byteLength(body, 'utf8'),
        ...extraHeaders
    });
    res.end(body);
}

function sendHtml(res, statusCode, html, extraHeaders = {}) {
    applyBaseSecurityHeaders(res);
    res.setHeader(
        'Content-Security-Policy',
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    res.writeHead(statusCode, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Length': Buffer.byteLength(html, 'utf8'),
        ...extraHeaders
    });
    res.end(html);
}

function readRawBody(req, maxBytes = MAX_BODY_BYTES) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        let finished = false;

        req.on('data', (chunk) => {
            if (finished) return;
            total += chunk.length;
            if (total > maxBytes) {
                finished = true;
                req.destroy();
                reject(new Error('Размер запроса превышает допустимый лимит'));
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (finished) return;
            finished = true;
            resolve(Buffer.concat(chunks).toString('utf8'));
        });
        req.on('error', (err) => {
            if (finished) return;
            finished = true;
            reject(err);
        });
    });
}

async function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
    const raw = await readRawBody(req, maxBytes);
    if (!raw.trim()) return {};
    try {
        return JSON.parse(raw);
    } catch {
        throw new Error('Некорректный формат JSON');
    }
}

async function readFormOrJsonBody(req) {
    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    const raw = await readRawBody(req);
    if (!raw.trim()) return {};
    if (contentType.includes('application/json')) {
        return JSON.parse(raw);
    }
    const params = new URLSearchParams(raw);
    return Object.fromEntries(params.entries());
}

function renderClaimPage({ title, heading, description, tokenValue = '', showButton = false, redirectHome = false, badge = 'Qwerty 1.7 · Безопасность', tone = 'info' }) {
    const badgeColor = tone === 'ok'
        ? 'rgba(16,185,129,0.2);border-color:rgba(52,211,153,0.45);color:#a7f3d0;'
        : tone === 'error'
            ? 'rgba(244,63,94,0.2);border-color:rgba(251,113,133,0.45);color:#fecdd3;'
            : 'rgba(99,102,241,0.22);border-color:rgba(129,140,248,0.45);color:#c7d2fe;';
    const refreshMeta = redirectHome ? '<meta http-equiv="refresh" content="2;url=/?creator_linked=1">' : '';
    const actionBlock = showButton
        ? `<form method="POST" action="/api/admin/claim" style="margin-top:20px;">
               <input type="hidden" name="t" value="${escapeHtml(tokenValue)}">
               <button type="submit" class="btn-primary">Привязать это устройство как Создателя</button>
           </form>
           <p class="hint">Одноразовая ссылка сгорит сразу после нажатия. Паролей и файлов ключей не требуется.</p>`
        : `<div style="margin-top:20px;">
               <a href="/?creator_linked=1" class="btn-secondary">Открыть Qwerty 1.7</a>
           </div>`;

    return `<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    ${refreshMeta}
    <title>${escapeHtml(title)}</title>
    <style>
        *{box-sizing:border-box;margin:0;padding:0;}
        body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
             background:radial-gradient(circle at 25% 20%,rgba(99,102,241,.22),transparent 45%),
                        radial-gradient(circle at 75% 80%,rgba(14,165,233,.16),transparent 45%),#070a12;
             color:#e2e8f0;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;}
        .card{max-width:440px;width:100%;background:rgba(12,17,30,.92);border:1px solid rgba(255,255,255,.12);
              border-radius:28px;padding:32px;text-align:center;box-shadow:0 24px 64px rgba(0,0,0,.6);}
        .badge{display:inline-block;font-size:12px;font-weight:600;padding:5px 12px;border-radius:999px;
               border:1px solid;margin-bottom:16px;background:${badgeColor}}
        h1{font-size:22px;font-weight:800;color:#fff;margin-bottom:10px;letter-spacing:-.02em;}
        p{font-size:14px;line-height:1.55;color:#cbd5e1;}
        .hint{font-size:12px;color:#94a3b8;margin-top:14px;}
        .btn-primary,.btn-secondary{display:inline-block;width:100%;padding:13px 18px;border-radius:999px;
               font-size:14px;font-weight:600;text-decoration:none;cursor:pointer;border:0;transition:transform .15s,opacity .15s;}
        .btn-primary{background:linear-gradient(90deg,#6366f1,#8b5cf6);color:#fff;box-shadow:0 8px 24px rgba(99,102,241,.35);}
        .btn-secondary{background:rgba(255,255,255,.1);color:#f1f5f9;border:1px solid rgba(255,255,255,.15);}
        .btn-primary:hover,.btn-secondary:hover{opacity:.92;transform:translateY(-1px);}
    </style>
</head>
<body>
    <main class="card">
        <div class="badge">${escapeHtml(badge)}</div>
        <h1>${escapeHtml(heading)}</h1>
        <p>${escapeHtml(description)}</p>
        ${actionBlock}
    </main>
</body>
</html>`;
}

// ===========================
// SERVER-SENT EVENTS (ЖИВАЯ СИНХРОНИЗАЦИЯ ДЛЯ ВСЕХ)
// ===========================
function getServerStats() {
    return {
        onlineCount: sseClients.size,
        uptimeSec: Math.floor(process.uptime()),
        memoryMb: Math.round(process.memoryUsage().rss / (1024 * 1024)),
        version: APP_VERSION
    };
}

function broadcastSseEvent(eventName, dataObj) {
    const chunk = `event: ${eventName}\ndata: ${JSON.stringify(dataObj)}\n\n`;
    for (const clientRes of sseClients) {
        try {
            if (!clientRes.writableEnded && !clientRes.destroyed) {
                clientRes.write(chunk);
            } else {
                sseClients.delete(clientRes);
            }
        } catch {
            sseClients.delete(clientRes);
        }
    }
}

function broadcastConfigUpdate() {
    broadcastSseEvent('config', {
        config: adminConfig,
        onlineCount: sseClients.size
    });
}

function broadcastOnlineCount() {
    broadcastSseEvent('online', {
        onlineCount: sseClients.size
    });
}

// Периодический ping, чтобы Render.com / Cloudflare не обрывали idle SSE-соединения
setInterval(() => {
    for (const clientRes of sseClients) {
        try {
            if (!clientRes.writableEnded && !clientRes.destroyed) {
                clientRes.write(': ping\n\n');
            } else {
                sseClients.delete(clientRes);
            }
        } catch {
            sseClients.delete(clientRes);
        }
    }
}, SSE_HEARTBEAT_MS).unref();

// ===========================
// ОСНОВНОЙ РОУТЕР HTTP
// ===========================
async function handleRequest(req, res) {
    const method = String(req.method || 'GET').toUpperCase();
    let pathname = '/';
    let searchParams = new URLSearchParams();
    try {
        const parsedUrl = new URL(req.url || '/', 'http://localhost');
        pathname = parsedUrl.pathname;
        searchParams = parsedUrl.searchParams;
    } catch {
        return sendJson(res, 400, { ok: false, error: 'Некорректный URL' });
    }

    // -----------------------------------------
    // 1. Health-check для Render.com
    // -----------------------------------------
    if (method === 'GET' && (pathname === '/health' || pathname === '/healthz')) {
        return sendJson(res, 200, { ok: true, version: APP_VERSION, uptimeSec: Math.floor(process.uptime()) });
    }

    // -----------------------------------------
    // 2. Публичный конфиг + тихое авто-определение создателя
    // -----------------------------------------
    if (method === 'GET' && pathname === '/api/public-config') {
        const device = getAuthenticatedDevice(req);
        if (boundDevices.length === 0) {
            issueAndLogInitialClaimLink('Ожидание первой привязки');
        }
        const headers = {};
        if (device) {
            // Продлеваем HttpOnly-куку создателя при каждом визите, чтобы она не истекала
            const rawToken = parseCookies(req)[DEVICE_COOKIE_NAME];
            if (rawToken) headers['Set-Cookie'] = buildDeviceCookieHeader(rawToken, req);
        }
        return sendJson(res, 200, {
            ok: true,
            serverManaged: true,
            version: APP_VERSION,
            authMode: boundDevices.length > 0 ? 'bound' : 'awaiting_claim',
            isCreator: Boolean(device),
            device: device ? sanitizeDeviceForClient(device, device.id) : null,
            config: adminConfig,
            onlineCount: sseClients.size,
            uptimeSec: Math.floor(process.uptime())
        }, headers);
    }

    // -----------------------------------------
    // 3. SSE-поток обновлений в реальном времени
    // -----------------------------------------
    if (method === 'GET' && pathname === '/api/events') {
        if (sseClients.size >= MAX_SSE_CLIENTS) {
            return sendJson(res, 503, { ok: false, error: 'Слишком много активных подключений' });
        }
        applyBaseSecurityHeaders(res);
        res.writeHead(200, {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-cache, no-transform',
            'Connection': 'keep-alive',
            'X-Accel-Buffering': 'no'
        });

        sseClients.add(res);
        res.write(`event: config\ndata: ${JSON.stringify({ config: adminConfig, onlineCount: sseClients.size })}\n\n`);
        broadcastOnlineCount();

        let closed = false;
        const onDisconnect = () => {
            if (closed) return;
            closed = true;
            sseClients.delete(res);
            broadcastOnlineCount();
        };
        req.on('close', onDisconnect);
        res.on('error', onDisconnect);
        return;
    }

    // -----------------------------------------
    // 4. Одноразовая привязка устройства создателя (GET не сжигает ссылку от превью!)
    // -----------------------------------------
    if (method === 'GET' && pathname === '/api/admin/claim') {
        const rateKey = getEphemeralRateKey(req);
        const limit = checkClaimRateLimit(rateKey);
        if (!limit.allowed) {
            return sendHtml(res, 429, renderClaimPage({
                title: 'Слишком много попыток — Qwerty 1.7',
                heading: 'Подождите немного',
                description: `Слишком много неудачных попыток. Повторите через ${limit.retrySec} сек.`,
                tone: 'error'
            }));
        }

        const rawToken = String(searchParams.get('t') || '').trim();
        const found = lookupClaim(rawToken);
        if (!found) {
            registerClaimFailure(rateKey);
            if (boundDevices.length === 0) {
                issueAndLogInitialClaimLink('Предыдущая ссылка недействительна');
            }
            return sendHtml(res, 403, renderClaimPage({
                title: 'Ссылка недействительна — Qwerty 1.7',
                heading: 'Одноразовая ссылка не найдена или истекла',
                description: boundDevices.length === 0
                    ? 'Проверьте консоль / Render Logs — если прошлая ссылка истекла, сервер выпустил новую.'
                    : 'Эта ссылка уже использована или устарела. Новую ссылку можно создать в панели создателя с уже привязанного устройства.',
                tone: 'error'
            }));
        }

        const isInvite = found.rec.kind === 'invite';
        return sendHtml(res, 200, renderClaimPage({
            title: 'Привязка устройства — Qwerty 1.7',
            heading: isInvite ? 'Привязать дополнительное устройство?' : 'Привязать это устройство?',
            description: 'После нажатия браузер автоматически запомнит это устройство с помощью защищённой HttpOnly-куки (256 бит). Никаких паролей, IP-проверок и файлов ключей больше не понадобится.',
            tokenValue: rawToken,
            showButton: true,
            badge: isInvite ? 'Доп. устройство · Qwerty 1.7' : 'Первая привязка · Qwerty 1.7'
        }));
    }

    if (method === 'POST' && pathname === '/api/admin/claim') {
        const wantsJson = String(req.headers.accept || '').toLowerCase().includes('application/json')
            || String(req.headers['content-type'] || '').toLowerCase().includes('application/json');

        if (!isSameOriginRequest(req)) {
            return wantsJson
                ? sendJson(res, 403, { ok: false, error: 'Недопустимый источник запроса (CSRF)' })
                : sendHtml(res, 403, renderClaimPage({
                    title: 'Ошибка безопасности — Qwerty 1.7',
                    heading: 'Запрос отклонён',
                    description: 'Обнаружено несовпадение источника запроса.',
                    tone: 'error'
                }));
        }

        const rateKey = getEphemeralRateKey(req);
        const limit = checkClaimRateLimit(rateKey);
        if (!limit.allowed) {
            return wantsJson
                ? sendJson(res, 429, { ok: false, error: `Подождите ${limit.retrySec} сек.` })
                : sendHtml(res, 429, renderClaimPage({
                    title: 'Лимит попыток — Qwerty 1.7',
                    heading: 'Слишком много попыток',
                    description: `Повторите через ${limit.retrySec} сек.`,
                    tone: 'error'
                }));
        }

        let body;
        try {
            body = await readFormOrJsonBody(req);
        } catch (err) {
            return wantsJson
                ? sendJson(res, 400, { ok: false, error: err.message })
                : sendHtml(res, 400, renderClaimPage({
                    title: 'Ошибка — Qwerty 1.7',
                    heading: 'Некорректный запрос',
                    description: err.message,
                    tone: 'error'
                }));
        }

        const rawClaimToken = String(body.t || '').trim();
        const found = lookupClaim(rawClaimToken);
        if (!found) {
            registerClaimFailure(rateKey);
            return wantsJson
                ? sendJson(res, 403, { ok: false, error: 'Ссылка недействительна, уже использована или истекла.' })
                : sendHtml(res, 403, renderClaimPage({
                    title: 'Ссылка сгорела — Qwerty 1.7',
                    heading: 'Не удалось привязать устройство',
                    description: 'Эта одноразовая ссылка уже использована или истекла.',
                    tone: 'error'
                }));
        }

        // Немедленно сжигаем одноразовую ссылку (строго однократное использование!)
        pendingClaims.delete(found.storedHash);

        if (boundDevices.length >= MAX_BOUND_DEVICES) {
            const msg = `Достигнут лимит привязанных устройств (${MAX_BOUND_DEVICES}). Отвяжите старое устройство в админ-панели.`;
            return wantsJson
                ? sendJson(res, 400, { ok: false, error: msg })
                : sendHtml(res, 400, renderClaimPage({
                    title: 'Лимит устройств — Qwerty 1.7',
                    heading: 'Слишком много устройств',
                    description: msg,
                    tone: 'error'
                }));
        }

        const rawDeviceToken = crypto.randomBytes(32).toString('base64url');
        const tokenHash = sha256Hex(rawDeviceToken);
        const now = Date.now();
        const newDevice = {
            id: 'dev_' + crypto.randomBytes(6).toString('hex'),
            tokenHash,
            label: parseFriendlyDeviceLabel(req.headers['user-agent']),
            createdAt: now,
            lastSeenAt: now
        };
        boundDevices.push(newDevice);
        claimRateBuckets.delete(rateKey);
        saveStateToDisk();

        const cookieHeader = buildDeviceCookieHeader(rawDeviceToken, req);
        console.log(`[Qwerty 1.7] Привязано устройство создателя: ${newDevice.label} (всего: ${boundDevices.length})`);

        if (wantsJson) {
            return sendJson(res, 200, {
                ok: true,
                device: sanitizeDeviceForClient(newDevice, newDevice.id),
                config: adminConfig,
                ...getServerStats()
            }, { 'Set-Cookie': cookieHeader });
        }

        return sendHtml(res, 200, renderClaimPage({
            title: 'Устройство привязано — Qwerty 1.7',
            heading: 'Готово! Это устройство подтверждено',
            description: `Устройство «${newDevice.label}» успешно привязано. Сейчас вы будете перенаправлены в Qwerty 1.7, где панель «Админ» откроется автоматически.`,
            badge: '✓ Устройство привязано',
            tone: 'ok',
            redirectHome: true
        }), { 'Set-Cookie': cookieHeader });
    }

    // -----------------------------------------
    // 5. Автоматическая проверка статуса создателя (без пароля и без 401 шума в консоли)
    // -----------------------------------------
    if (method === 'GET' && pathname === '/api/admin/status') {
        const device = getAuthenticatedDevice(req);
        if (!device) {
            if (boundDevices.length === 0) {
                issueAndLogInitialClaimLink('Запрос статуса до первой привязки');
            }
            return sendJson(res, 200, {
                ok: true,
                authenticated: false,
                authMode: boundDevices.length > 0 ? 'bound' : 'awaiting_claim',
                isRender: IS_RENDER,
                boundDeviceCount: boundDevices.length,
                version: APP_VERSION
            });
        }

        const rawToken = parseCookies(req)[DEVICE_COOKIE_NAME];
        const headers = rawToken ? { 'Set-Cookie': buildDeviceCookieHeader(rawToken, req) } : {};
        return sendJson(res, 200, {
            ok: true,
            authenticated: true,
            authMode: 'bound',
            isRender: IS_RENDER,
            device: sanitizeDeviceForClient(device, device.id),
            devices: boundDevices.map(d => sanitizeDeviceForClient(d, device.id)),
            config: adminConfig,
            ...getServerStats()
        }, headers);
    }

    // -----------------------------------------
    // 6. Защищённые действия панели создателя (требуется HttpOnly-кука устройства + проверка Origin)
    // -----------------------------------------
    if (pathname.startsWith('/api/admin/') && method === 'POST') {
        if (!isSameOriginRequest(req)) {
            return sendJson(res, 403, { ok: false, error: 'Недопустимый источник запроса (CSRF).' });
        }
        const device = getAuthenticatedDevice(req);
        if (!device) {
            return sendJson(res, 403, {
                ok: false,
                error: boundDevices.length === 0
                    ? 'Сначала привяжите устройство через одноразовую ссылку в логах сервера.'
                    : 'Это устройство не привязано как устройство создателя.'
            });
        }

        // Обновление глобальной конфигурации Qwerty 1.7
        if (pathname === '/api/admin/config') {
            try {
                const patch = await readJsonBody(req);
                adminConfig = mergeConfigPatch(adminConfig, patch);
                saveStateToDisk();
                broadcastConfigUpdate();
                return sendJson(res, 200, {
                    ok: true,
                    config: adminConfig,
                    ...getServerStats()
                });
            } catch (err) {
                return sendJson(res, 400, { ok: false, error: err.message });
            }
        }

        // Живое событие всем подключённым пользователям (метель / предложение обновить страницу)
        if (pathname === '/api/admin/event') {
            try {
                const body = await readJsonBody(req);
                const eventType = String(body.type || '').trim();
                if (eventType !== 'blizzard' && eventType !== 'reload') {
                    return sendJson(res, 400, { ok: false, error: 'Неизвестный тип события.' });
                }
                broadcastSseEvent(eventType, { ts: Date.now() });
                return sendJson(res, 200, {
                    ok: true,
                    event: eventType,
                    onlineCount: sseClients.size
                });
            } catch (err) {
                return sendJson(res, 400, { ok: false, error: err.message });
            }
        }

        // Сброс всех настроек сервера к значениям по умолчанию (привязки устройств сохраняются)
        if (pathname === '/api/admin/reset') {
            adminConfig = createDefaultAdminConfig();
            saveStateToDisk();
            broadcastConfigUpdate();
            return sendJson(res, 200, {
                ok: true,
                config: adminConfig,
                devices: boundDevices.map(d => sanitizeDeviceForClient(d, device.id)),
                ...getServerStats()
            });
        }

        // Создание временной 10-минутной ссылки для привязки ещё одного устройства (например, телефона)
        if (pathname === '/api/admin/devices/invite') {
            if (boundDevices.length >= MAX_BOUND_DEVICES) {
                return sendJson(res, 400, {
                    ok: false,
                    error: `Достигнут лимит устройств (${MAX_BOUND_DEVICES}). Сначала отвяжите одно из старых.`
                });
            }
            const { rawToken, expiresAt } = createClaimToken('invite', INVITE_CLAIM_TTL_MS);
            const claimPath = `/api/admin/claim?t=${rawToken}`;
            const claimUrl = `${getTrustedBaseUrl(req)}${claimPath}`;
            return sendJson(res, 200, {
                ok: true,
                claimUrl,
                claimPath,
                expiresAt
            });
        }

        // Отвязка устройств: одного конкретного, всех остальных, текущего или вообще всех
        if (pathname === '/api/admin/devices/revoke') {
            try {
                const body = await readJsonBody(req);
                const scope = String(body.scope || '').trim();
                const targetId = String(body.deviceId || '').trim();
                const headers = {};
                let revokedCurrent = false;

                if (scope === 'all') {
                    boundDevices = [];
                    pendingClaims.clear();
                    revokedCurrent = true;
                    headers['Set-Cookie'] = buildClearDeviceCookieHeader(req);
                    saveStateToDisk();
                    issueAndLogInitialClaimLink('Все устройства были отвязаны');
                } else if (scope === 'others') {
                    boundDevices = boundDevices.filter(d => d.id === device.id);
                    saveStateToDisk();
                } else if (scope === 'current' || (targetId && targetId === device.id)) {
                    boundDevices = boundDevices.filter(d => d.id !== device.id);
                    revokedCurrent = true;
                    headers['Set-Cookie'] = buildClearDeviceCookieHeader(req);
                    saveStateToDisk();
                    if (boundDevices.length === 0) {
                        issueAndLogInitialClaimLink('Последнее устройство было отвязано');
                    }
                } else if (targetId) {
                    const before = boundDevices.length;
                    boundDevices = boundDevices.filter(d => d.id !== targetId);
                    if (boundDevices.length === before) {
                        return sendJson(res, 404, { ok: false, error: 'Устройство не найдено.' });
                    }
                    saveStateToDisk();
                } else {
                    return sendJson(res, 400, { ok: false, error: 'Укажите deviceId или scope.' });
                }

                return sendJson(res, 200, {
                    ok: true,
                    revokedCurrent,
                    devices: revokedCurrent ? [] : boundDevices.map(d => sanitizeDeviceForClient(d, device.id)),
                    boundDeviceCount: boundDevices.length
                }, headers);
            } catch (err) {
                return sendJson(res, 400, { ok: false, error: err.message });
            }
        }

        // Выход (отвязывает текущее устройство; если оно последнее — выпускает новую ссылку в логи)
        if (pathname === '/api/admin/logout') {
            boundDevices = boundDevices.filter(d => d.id !== device.id);
            saveStateToDisk();
            if (boundDevices.length === 0) {
                issueAndLogInitialClaimLink('Выход последнего устройства');
            }
            return sendJson(res, 200, {
                ok: true,
                boundDeviceCount: boundDevices.length
            }, { 'Set-Cookie': buildClearDeviceCookieHeader(req) });
        }

        return sendJson(res, 404, { ok: false, error: 'Неизвестный админ-эндпоинт' });
    }

    // -----------------------------------------
    // 6.5. Транзитный AI-прокси (ключи хранятся только на сервере, чаты не логируются)
    // -----------------------------------------
    if (method === 'POST' && pathname === '/api/chat') {
        if (typeof fetch !== 'function') {
            return sendJson(res, 500, { ok: false, error: 'Нужен Node.js 18+ для встроенного fetch.' });
        }
        if (!isSameOriginRequest(req)) {
            return sendJson(res, 403, { ok: false, error: 'Недопустимый источник запроса (CSRF).' });
        }

        const callerIsCreator = Boolean(getAuthenticatedDevice(req));
        if (adminConfig.maintenance.enabled && !callerIsCreator) {
            return sendJson(res, 503, { ok: false, error: adminConfig.maintenance.message || 'Технический перерыв.' });
        }
        if (adminConfig.limits.readOnlyMode && !callerIsCreator) {
            return sendJson(res, 403, { ok: false, error: adminConfig.limits.readOnlyMessage || 'Отправка сообщений приостановлена.' });
        }

        let body;
        try {
            body = await readJsonBody(req, MAX_CHAT_BODY_BYTES);
        } catch (err) {
            return sendJson(res, 400, { ok: false, error: err.message });
        }

        const modelKey = String(body.modelKey || '').trim();
        const modelCfg = SERVER_MODELS_CONFIG[modelKey];
        if (!modelCfg) {
            return sendJson(res, 400, { ok: false, error: 'Неизвестный режим модели.' });
        }
        if (adminConfig.models?.[modelKey]?.enabled === false) {
            return sendJson(res, 403, { ok: false, error: `Режим ${modelCfg.name} временно отключён создателем.` });
        }

        const apiKeys = getModelApiKeys(modelKey);
        if (!apiKeys.length) {
            const needVar = modelCfg.provider === 'cohere' ? 'COHERE_API_KEY' : 'GEMINI_API_KEY';
            return sendJson(res, 503, {
                ok: false,
                error: `На сервере не задан API-ключ для режима ${modelCfg.name}. Добавьте переменную окружения ${needVar} в настройках хостинга.`
            });
        }

        const rawHistory = Array.isArray(body.history) ? body.history : [];
        const history = rawHistory
            .filter(m => m && (m.role === 'user' || m.role === 'model') && typeof m.text === 'string')
            .slice(-MAX_CHAT_HISTORY)
            .map(m => ({ role: m.role, text: m.text.slice(0, 100000) }));

        if (!history.length) {
            return sendJson(res, 400, { ok: false, error: 'Пустая история сообщений.' });
        }

        const systemPrompt = typeof body.systemPrompt === 'string' ? body.systemPrompt.slice(0, 16000) : '';
        const rawTemp = Number(body.temperature);
        const temperature = Number.isFinite(rawTemp) ? Math.max(0, Math.min(2, rawTemp)) : 0.7;

        const rawAttachments = Array.isArray(body.attachmentParts) ? body.attachmentParts : [];
        const attachmentParts = rawAttachments
            .slice(0, MAX_CHAT_ATTACHMENTS)
            .filter(p => p && isPlainObject(p.inlineData) && typeof p.inlineData.mimeType === 'string' && /^image\//i.test(p.inlineData.mimeType) && typeof p.inlineData.data === 'string' && p.inlineData.data.length > 0)
            .map(p => ({ inlineData: { mimeType: p.inlineData.mimeType, data: p.inlineData.data } }));

        const abortController = new AbortController();
        const timeoutId = setTimeout(() => abortController.abort(new Error('timeout')), CHAT_TIMEOUT_MS);
        const onResClose = () => {
            if (!res.writableEnded) abortController.abort(new Error('client_closed'));
        };
        res.on('close', onResClose);

        try {
            const chain = [modelCfg.apiModel].concat(modelCfg.fallbackModels || []);
            let lastError = new Error('Нет доступных моделей');
            for (let mIdx = 0; mIdx < chain.length; mIdx++) {
                const candidateModel = chain[mIdx];
                const usedFallback = mIdx > 0;
                for (let kIdx = 0; kIdx < apiKeys.length; kIdx++) {
                    if (abortController.signal.aborted) {
                        throw abortController.signal.reason || new Error('Прервано');
                    }
                    try {
                        const text = modelCfg.provider === 'cohere'
                            ? await callCohereSingleServer({
                                apiModel: candidateModel, apiKey: apiKeys[kIdx],
                                systemPrompt, history, temperature, signal: abortController.signal
                            })
                            : await callGeminiSingleServer({
                                apiModel: candidateModel, apiKey: apiKeys[kIdx],
                                systemPrompt, history, attachmentParts, temperature, signal: abortController.signal
                            });
                        return sendJson(res, 200, { ok: true, text, usedFallback });
                    } catch (err) {
                        if (abortController.signal.aborted) throw err;
                        lastError = err;
                    }
                }
            }
            throw lastError;
        } catch (err) {
            if (res.writableEnded || res.destroyed) return;
            const reasonMsg = abortController.signal.aborted ? String(abortController.signal.reason?.message || '') : '';
            if (reasonMsg === 'timeout') {
                return sendJson(res, 504, { ok: false, error: 'Время ожидания ответа от модели истекло.' });
            }
            if (reasonMsg === 'client_closed') return;
            return sendJson(res, 502, { ok: false, error: sanitizeUpstreamError(err.message, apiKeys) });
        } finally {
            clearTimeout(timeoutId);
            res.removeListener('close', onResClose);
        }
    }

    // Любой другой /api/* запрос
    if (pathname.startsWith('/api/')) {
        return sendJson(res, 404, { ok: false, error: 'Маршрут не найден' });
    }

    // -----------------------------------------
    // 7. Отдача единственного фронтенд-файла index.html
    // -----------------------------------------
    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        try {
            if (!fs.existsSync(INDEX_PATH)) {
                return sendHtml(res, 503, renderClaimPage({
                    title: 'Qwerty 1.7 — Ожидание index.html',
                    heading: 'Файл index.html пока не найден',
                    description: 'Положите index.html рядом с server.js в папку QWERTY_AI и обновите страницу.',
                    badge: 'Сервер работает'
                }));
            }
            const html = fs.readFileSync(INDEX_PATH, 'utf8');
            applyBaseSecurityHeaders(res);
            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'Cache-Control': 'no-cache',
                'Content-Length': Buffer.byteLength(html, 'utf8')
            });
            res.end(html);
            return;
        } catch (err) {
            console.error('[Qwerty 1.7] Ошибка чтения index.html:', err.message);
            return sendJson(res, 500, { ok: false, error: 'Ошибка чтения index.html' });
        }
    }

    // Все остальные пути — 404 (исходники server.js и state-файл никогда не отдаются)
    applyBaseSecurityHeaders(res);
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
}

// ===========================
// ЗАПУСК И КОРРЕКТНОЕ ЗАВЕРШЕНИЕ
// ===========================
loadStateFromDisk();

const server = http.createServer((req, res) => {
    Promise.resolve(handleRequest(req, res)).catch((err) => {
        console.error('[Qwerty 1.7] Неперехваченная ошибка запроса:', err);
        if (!res.headersSent) {
            sendJson(res, 500, { ok: false, error: 'Внутренняя ошибка сервера' });
        } else if (!res.writableEnded) {
            res.end();
        }
    });
});

server.on('error', (err) => {
    if (err && err.code === 'EADDRINUSE') {
        console.error(`[Qwerty 1.7] Порт ${PORT} уже занят. Закройте другой процесс или укажите PORT=...`);
    } else {
        console.error('[Qwerty 1.7] Ошибка сервера:', err);
    }
    process.exit(1);
});

server.listen(PORT, HOST, () => {
    console.log('===============================================================');
    console.log(`  Qwerty ${APP_VERSION} — AI Chat (cook1e AI)`);
    console.log(`  Сервер запущен: http://localhost:${PORT}`);
    console.log(`  Привязано устройств создателя: ${boundDevices.length}`);
    console.log('  Паролей, ключей и IP-проверок нет. Чаты не читаются и не хранятся.');
    console.log('===============================================================');

    if (boundDevices.length === 0) {
        issueAndLogInitialClaimLink('Первый запуск');
    }
});

function gracefulShutdown(signal) {
    console.log(`\n[Qwerty 1.7] Получен сигнал ${signal}, завершение работы...`);
    saveStateToDisk();
    for (const clientRes of sseClients) {
        try { clientRes.end(); } catch {}
    }
    sseClients.clear();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));