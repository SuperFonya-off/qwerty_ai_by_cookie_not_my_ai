const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const INDEX_PATH = path.join(__dirname, 'index.html');
const DATA_PATH = path.join(__dirname, 'qwerty-state.json');

// Пароль админа (при желании можно переопределить через переменную ADMIN_PASSWORD на Render)
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'FJK52SGJKSGKS141DEOJK1948';
const ADMIN_PASSWORD_HASH = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();

const COOKIE_NAME = 'qwerty_admin_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 30; // 30 дней

const DEFAULT_SETTINGS = {
    maintenance: false,
    maintenanceMessage: 'У Qwerty сейчас технический перерыв. Пожалуйста, подождите.',
    winterMode: 'user', // 'user' | 'force_on' | 'force_off'
    disabledModels: [], // ['lite', 'classic', 'pro', 'ultra', 'nova']
    bannerText: '',
    bannerType: 'info', // 'info' | 'warning'
    readOnly: false,
    forceBlizzard: false,
    updateNotice: ''
};

let serverState = loadServerState();
const sessions = new Map(); // tokenHash -> expiresAt

function loadServerState() {
    try {
        if (fs.existsSync(DATA_PATH)) {
            const parsed = JSON.parse(fs.readFileSync(DATA_PATH, 'utf8'));
            return { ...DEFAULT_SETTINGS, ...(parsed || {}) };
        }
    } catch (_) {}
    return { ...DEFAULT_SETTINGS };
}

function saveServerState() {
    try {
        fs.writeFileSync(DATA_PATH, JSON.stringify(serverState, null, 2), 'utf8');
    } catch (_) {}
}

function parseCookies(req) {
    const out = {};
    const header = req.headers.cookie || '';
    header.split(';').forEach(part => {
        const idx = part.indexOf('=');
        if (idx === -1) return;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        out[k] = decodeURIComponent(v);
    });
    return out;
}

function hashToken(token) {
    return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function isAdmin(req) {
    const cookies = parseCookies(req);
    const token = cookies[COOKIE_NAME];
    if (!token) return false;
    const h = hashToken(token);
    const exp = sessions.get(h);
    if (!exp) return false;
    if (Date.now() > exp) {
        sessions.delete(h);
        return false;
    }
    return true;
}

function safeEqualPassword(input) {
    const inputHash = crypto.createHash('sha256').update(String(input || '')).digest();
    return crypto.timingSafeEqual(inputHash, ADMIN_PASSWORD_HASH);
}

function readJsonBody(req, maxBytes = 15 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
        let size = 0;
        const chunks = [];
        req.on('data', chunk => {
            size += chunk.length;
            if (size > maxBytes) {
                reject(new Error('Слишком большой запрос'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            try {
                const raw = Buffer.concat(chunks).toString('utf8');
                resolve(raw ? JSON.parse(raw) : {});
            } catch (_) {
                reject(new Error('Некорректный JSON'));
            }
        });
        req.on('error', reject);
    });
}

function sendJson(res, status, data, extraHeaders = {}) {
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        ...extraHeaders
    });
    res.end(JSON.stringify(data));
}

function setSessionCookie(req, res, token, clear = false) {
    const isHttps = req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production';
    const parts = [
        `${COOKIE_NAME}=${clear ? '' : encodeURIComponent(token)}`,
        'Path=/',
        'HttpOnly',
        'SameSite=Strict',
        clear ? 'Max-Age=0' : `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
    ];
    if (isHttps) parts.push('Secure');
    return parts.join('; ');
}

function splitKeys(val) {
    return String(val || '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);
}

function getGeminiKeys(modelKey) {
    const specific = splitKeys(process.env[`GEMINI_KEYS_${String(modelKey || '').toUpperCase()}`]);
    const list = splitKeys(process.env.GEMINI_API_KEYS);
    const single = splitKeys(process.env.GEMINI_API_KEY);
    return [...new Set([...specific, ...list, ...single])];
}

async function handleProxyChat(req, res) {
    if (serverState.maintenance && !isAdmin(req)) {
        return sendJson(res, 503, { error: serverState.maintenanceMessage });
    }
    if (serverState.readOnly && !isAdmin(req)) {
        return sendJson(res, 403, { error: 'Сервер сейчас в режиме «только чтение».' });
    }

    const body = await readJsonBody(req);
    const provider = body.provider || 'gemini'; // 'gemini' | 'cohere'
    const modelKey = String(body.modelKey || 'classic').toLowerCase();

    if (serverState.disabledModels.includes(modelKey) && !isAdmin(req)) {
        return sendJson(res, 403, { error: `Модель «${modelKey}» временно отключена.` });
    }

    if (provider === 'cohere') {
        const cohereKey = (process.env.COHERE_API_KEY || '').trim();
        if (!cohereKey) {
            return sendJson(res, 500, { error: 'COHERE_API_KEY не задан на сервере.' });
        }
        const model = body.apiModel || 'command-a-03-2025';
        const r = await fetch('https://api.cohere.com/v2/chat', {
            method: 'POST',
            headers: {
                'Authorization': `Bearer ${cohereKey}`,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(body.payload || { model, messages: body.messages || [] })
        });
        const data = await r.json().catch(() => ({}));
        return sendJson(res, r.status, data);
    }

    const keys = getGeminiKeys(modelKey);
    if (!keys.length) {
        return sendJson(res, 500, { error: 'GEMINI_API_KEY / GEMINI_API_KEYS не заданы на сервере.' });
    }

    const models = Array.isArray(body.models) && body.models.length
        ? body.models
        : [body.apiModel || 'gemini-3.8-flash'];

    let lastError = 'Не удалось получить ответ';
    let lastStatus = 502;

    for (const apiModel of models) {
        for (let i = 0; i < keys.length; i++) {
            const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(apiModel)}:generateContent?key=${encodeURIComponent(keys[i])}`;
            try {
                const r = await fetch(url, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body.payload || {})
                });
                const data = await r.json().catch(() => ({}));
                if (r.ok) {
                    return sendJson(res, 200, { ...data, _usedModel: apiModel, _keyIndex: i });
                }
                lastStatus = r.status;
                lastError = data?.error?.message || `HTTP ${r.status}`;
            } catch (err) {
                lastStatus = 502;
                lastError = err.message || 'Ошибка сети';
            }
        }
    }

    return sendJson(res, lastStatus, { error: lastError });
}

const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;

    try {
        // Публичные настройки (без секретов)
        if (req.method === 'GET' && pathname === '/api/config') {
            return sendJson(res, 200, {
                settings: serverState,
                isAdmin: isAdmin(req)
            });
        }

        // Проверка статуса админа
        if (req.method === 'GET' && pathname === '/api/admin/status') {
            return sendJson(res, 200, { isAdmin: isAdmin(req) });
        }

        // Вход по паролю
        if (req.method === 'POST' && pathname === '/api/admin/login') {
            const body = await readJsonBody(req, 8192);
            if (!safeEqualPassword(body.password)) {
                return sendJson(res, 401, { ok: false, error: 'Неверный пароль' });
            }
            const token = crypto.randomBytes(32).toString('hex');
            sessions.set(hashToken(token), Date.now() + SESSION_TTL_MS);
            return sendJson(res, 200, { ok: true, isAdmin: true }, {
                'Set-Cookie': setSessionCookie(req, res, token, false)
            });
        }

        // Выход
        if (req.method === 'POST' && pathname === '/api/admin/logout') {
            const cookies = parseCookies(req);
            if (cookies[COOKIE_NAME]) sessions.delete(hashToken(cookies[COOKIE_NAME]));
            return sendJson(res, 200, { ok: true, isAdmin: false }, {
                'Set-Cookie': setSessionCookie(req, res, '', true)
            });
        }

        // Обновление админ-настроек
        if (req.method === 'POST' && pathname === '/api/admin/settings') {
            if (!isAdmin(req)) {
                return sendJson(res, 403, { ok: false, error: 'Требуется вход в админку' });
            }
            const body = await readJsonBody(req, 32768);
            const next = { ...serverState };

            if (typeof body.maintenance === 'boolean') next.maintenance = body.maintenance;
            if (typeof body.maintenanceMessage === 'string') next.maintenanceMessage = body.maintenanceMessage.slice(0, 300);
            if (['user', 'force_on', 'force_off'].includes(body.winterMode)) next.winterMode = body.winterMode;
            if (Array.isArray(body.disabledModels)) {
                next.disabledModels = body.disabledModels.map(m => String(m).toLowerCase()).slice(0, 10);
            }
            if (typeof body.bannerText === 'string') next.bannerText = body.bannerText.slice(0, 300);
            if (['info', 'warning'].includes(body.bannerType)) next.bannerType = body.bannerType;
            if (typeof body.readOnly === 'boolean') next.readOnly = body.readOnly;
            if (typeof body.forceBlizzard === 'boolean') next.forceBlizzard = body.forceBlizzard;
            if (typeof body.updateNotice === 'string') next.updateNotice = body.updateNotice.slice(0, 300);

            serverState = next;
            saveServerState();
            return sendJson(res, 200, { ok: true, settings: serverState });
        }

        // Прокси-запросы к ИИ (чаты нигде не сохраняются)
        if (req.method === 'POST' && pathname === '/api/chat') {
            return await handleProxyChat(req, res);
        }

        // Раздача index.html
        if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
            const html = fs.readFileSync(INDEX_PATH, 'utf8');
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(html);
        }

        sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
        sendJson(res, 500, { error: err.message || 'Internal server error' });
    }
});

server.listen(PORT, () => {
    console.log(`Qwerty server running on port ${PORT}`);
});
