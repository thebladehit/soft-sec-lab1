const uuid = require('uuid');
const express = require('express');
const onFinished = require('on-finished');
const bodyParser = require('body-parser');
const path = require('path');
const port = 3000;
const fs = require('fs');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const auth0Config = require('./auth0-config');

const app = express();
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({extended: true}));

const SESSION_KEY = 'Authorization';

const AUTH0_DOMAIN = auth0Config.AUTH0_DOMAIN;
const AUTH0_CLIENT_ID = auth0Config.AUTH0_CLIENT_ID;
const AUTH0_CLIENT_SECRET = auth0Config.AUTH0_CLIENT_SECRET;
const AUTH0_AUDIENCE = auth0Config.AUTH0_AUDIENCE;
const AUTH0_CONNECTION = auth0Config.AUTH0_CONNECTION;

const ENCRYPTION_KEY = crypto.createHash('sha256').update(AUTH0_CLIENT_SECRET || 'default-secret-key').digest();
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 16; // 16 bytes for AES

async function authenticateWithAuth0(username, password) {
    try {
        const requestData = {
            grant_type: 'password',
            username: username,
            password: password,
            client_id: AUTH0_CLIENT_ID,
            client_secret: AUTH0_CLIENT_SECRET,
            connection: AUTH0_CONNECTION,
            scope: 'openid profile email offline_access'
        };

        if (AUTH0_AUDIENCE) {
            requestData.audience = AUTH0_AUDIENCE;
        }

        const response = await axios.post(`https://${AUTH0_DOMAIN}/oauth/token`, requestData, {
            headers: {
                'Content-Type': 'application/json'
            }
        });

        return response.data;
    } catch (error) {
        console.error('Auth0 authentication error:', error.response?.data || error.message);
        throw error;
    }
}

async function getManagementToken() {
    try {
        const response = await axios.post(`https://${AUTH0_DOMAIN}/oauth/token`, {
            client_id: AUTH0_CLIENT_ID,
            client_secret: AUTH0_CLIENT_SECRET,
            audience: `https://${AUTH0_DOMAIN}/api/v2/`,
            grant_type: 'client_credentials'
        }, {
            headers: {
                'Content-Type': 'application/json'
            }
        });

        return response.data.access_token;
    } catch (error) {
        console.error('Management token error:', error.response?.data || error.message);
        throw error;
    }
}

async function createAuth0User(email, password, name) {
    try {
        const managementToken = await getManagementToken();

        const response = await axios.post(`https://${AUTH0_DOMAIN}/api/v2/users`, {
            connection: AUTH0_CONNECTION,
            email: email,
            password: password,
            name: name,
            email_verified: false
        }, {
            headers: {
                'Authorization': `Bearer ${managementToken}`,
                'Content-Type': 'application/json'
            }
        });

        return response.data;
    } catch (error) {
        console.error('Create user error:', error.response?.data || error.message);
        throw error;
    }
}

async function refreshAuth0Token(refreshToken) {
    console.log('here');
    try {
        const response = await axios.post(`https://${AUTH0_DOMAIN}/oauth/token`, {
            grant_type: 'refresh_token',
            refresh_token: refreshToken,
            client_id: AUTH0_CLIENT_ID,
            client_secret: AUTH0_CLIENT_SECRET
        }, {
            headers: {
                'Content-Type': 'application/json'
            }
        });

        return response.data;
    } catch (error) {
        console.error('Refresh token error:', error.response?.data || error.message);
        throw error;
    }
}

function encryptPayload(payload) {
    try {
        // Конвертуємо payload в JSON рядок
        const payloadString = JSON.stringify(payload);
        
        // Генеруємо випадковий IV (Initialization Vector)
        const iv = crypto.randomBytes(IV_LENGTH);
        
        // Створюємо cipher для шифрування
        const cipher = crypto.createCipheriv(ALGORITHM, ENCRYPTION_KEY, iv);
        
        // Шифруємо дані
        let encrypted = cipher.update(payloadString, 'utf8', 'base64');
        encrypted += cipher.final('base64');
        
        // Отримуємо authentication tag (для GCM)
        const authTag = cipher.getAuthTag();
        
        // Об'єднуємо IV, authTag та зашифровані дані
        const result = {
            iv: iv.toString('base64'),
            authTag: authTag.toString('base64'),
            encrypted: encrypted
        };
        
        // Повертаємо як base64 рядок
        return Buffer.from(JSON.stringify(result)).toString('base64');
    } catch (error) {
        console.error('Error encrypting payload:', error.message);
        throw new Error('Failed to encrypt payload');
    }
}

function decryptPayload(encryptedPayload) {
    try {
        // Декодуємо base64 рядок
        const data = JSON.parse(Buffer.from(encryptedPayload, 'base64').toString('utf8'));
        
        // Витягуємо компоненти
        const iv = Buffer.from(data.iv, 'base64');
        const authTag = Buffer.from(data.authTag, 'base64');
        const encrypted = data.encrypted;
        
        // Створюємо decipher для розшифрування
        const decipher = crypto.createDecipheriv(ALGORITHM, ENCRYPTION_KEY, iv);
        decipher.setAuthTag(authTag);
        
        // Розшифровуємо дані
        let decrypted = decipher.update(encrypted, 'base64', 'utf8');
        decrypted += decipher.final('utf8');
        
        // Парсимо JSON
        return JSON.parse(decrypted);
    } catch (error) {
        console.error('Error decrypting payload:', error.message);
        return null;
    }
}

let auth0PublicKey = null;
let publicKeyFetchTime = null;
const PUBLIC_KEY_CACHE_TTL = 24 * 60 * 60 * 1000; // 24 години

async function getAuth0PublicKey() {
    // Перевіряємо кеш
    if (auth0PublicKey && publicKeyFetchTime) {
        const now = Date.now();
        if (now - publicKeyFetchTime < PUBLIC_KEY_CACHE_TTL) {
            return auth0PublicKey;
        }
    }

    try {
        const pemUrl = `https://${AUTH0_DOMAIN}/pem`;
        console.log(`Fetching public key from ${pemUrl}`);
        
        const response = await axios.get(pemUrl);
        auth0PublicKey = response.data;
        publicKeyFetchTime = Date.now();
        
        console.log('Public key fetched and cached successfully');
        return auth0PublicKey;
    } catch (error) {
        console.error('Error fetching Auth0 public key:', error.response?.data || error.message);
        throw new Error('Failed to fetch Auth0 public key');
    }
}

function isJWTFormat(token) {
    if (!token || typeof token !== 'string') {
        return false;
    }
    
    // JWT має формат: header.payload.signature (3 частини, розділені крапками)
    const parts = token.split('.');
    return parts.length === 3;
}

async function verifyJWTToken(token) {
    try {
        // Перевіряємо, чи токен має формат JWT
        if (!isJWTFormat(token)) {
            console.log('Token is not in JWT format, skipping signature verification');
            return null;
        }

        // Отримуємо публічний ключ
        const publicKey = await getAuth0PublicKey();
        
        // Декодуємо токен без перевірки для отримання header
        const decoded = jwt.decode(token, { complete: true });
        
        if (!decoded || !decoded.header || !decoded.payload) {
            console.error('Invalid JWT token format - cannot decode');
            return null;
        }

        // Визначаємо алгоритм підпису
        const algorithm = decoded.header.alg;
        
        // Auth0 зазвичай використовує RS256 для асиметричних ключів
        // Але можуть бути і інші алгоритми
        const allowedAlgorithms = ['RS256', 'RS384', 'RS512'];
        
        if (!allowedAlgorithms.includes(algorithm)) {
            console.error(`Unsupported algorithm: ${algorithm}. Allowed: ${allowedAlgorithms.join(', ')}`);
            return null;
        }

        // Перевіряємо підпис токена
        const verified = jwt.verify(token, publicKey, {
            algorithms: allowedAlgorithms,
            audience: AUTH0_AUDIENCE || undefined,
            issuer: `https://${AUTH0_DOMAIN}/`
        });

        console.log('JWT token signature verified successfully');
        return verified;
    } catch (error) {
        if (error.name === 'TokenExpiredError') {
            console.error('JWT token has expired');
        } else if (error.name === 'JsonWebTokenError') {
            console.error('JWT token verification failed:', error.message);
        } else if (error.name === 'NotBeforeError') {
            console.error('JWT token not active yet');
        } else {
            console.error('JWT verification error:', error.message);
        }
        return null;
    }
}

function isTokenExpiringSoon(sessionData, thresholdSeconds = 10) {
    try {
        console.log('here');
        if (!sessionData || !sessionData.tokenCreatedAt || !sessionData.tokenExpiresIn) {
            console.log('No token metadata available');
            return false;
        }
        
        const now = Date.now();
        const tokenCreatedAt = sessionData.tokenCreatedAt;
        const tokenExpiresIn = sessionData.tokenExpiresIn * 1000; // Конвертуємо в мілісекунди
        
        const timeElapsed = now - tokenCreatedAt;
        const timeUntilExpiry = tokenExpiresIn - timeElapsed;
        
        console.log(`Token expires in ${Math.floor(timeUntilExpiry / 1000)} seconds`);

        // return timeUntilExpiry <= (thresholdSeconds * 1000);
        return true;
    } catch (error) {
        console.error('Token validation error:', error.message);
        return false;
    }
}

class Session {
    #sessions = {}

    constructor() {
        try {
            this.#sessions = fs.readFileSync('./sessions.json', 'utf8');
            this.#sessions = JSON.parse(this.#sessions.trim());
        } catch (e) {
            this.#sessions = {};
        }
    }

    #storeSessions() {
        fs.writeFileSync('./sessions.json', JSON.stringify(this.#sessions), 'utf-8');
    }

    set(key, value) {
        if (!value) {
            value = {};
        }
        this.#sessions[key] = value;
        this.#storeSessions();
    }

    get(key) {
        return this.#sessions[key];
    }

    init(res) {
        const sessionId = uuid.v4();
        this.set(sessionId);

        return sessionId;
    }

    destroy(req, res) {
        const sessionId = req.sessionId;
        delete this.#sessions[sessionId];
        this.#storeSessions();
    }

    findByToken(token) {
        for (const [sessionId, data] of Object.entries(this.#sessions)) {
            if (data.accessToken === token) {
                return { sessionId, data };
            }
        }
        return null;
    }
}

const sessions = new Session();

app.use(async (req, res, next) => {
    let currentSession = {};
    let sessionId = req.get(SESSION_KEY);

    const authHeader = req.get('Authorization');
    if (authHeader && authHeader.startsWith('Bearer ')) {
        const token = authHeader.substring(7);

        // Перевіряємо, чи токен має формат JWT
        let verifiedToken = null;
        if (isJWTFormat(token)) {
            console.log('here');
            // Якщо токен має формат JWT - обов'язково перевіряємо підпис
            verifiedToken = await verifyJWTToken(token);
            
            if (!verifiedToken) {
                console.error('JWT token signature verification failed');
                return res.status(401).json({
                    error: 'Invalid or expired token',
                    message: 'JWT token signature verification failed'
                });
            }

            console.log('JWT token verified, payload:', {
                sub: verifiedToken.sub,
                exp: verifiedToken.exp,
                iat: verifiedToken.iat
            });
        } else {
            // Якщо токен не має формату JWT (наприклад, opaque token) - пропускаємо перевірку підпису
            console.log('Token is not JWT format, skipping signature verification (may be opaque token)');
        }

        // Шукаємо session data за токеном або session ID
        let sessionData = null;
        const sessionId = req.get('X-Session-ID');
        
        if (sessionId) {
            // Якщо є session ID, використовуємо його
            sessionData = sessions.get(sessionId);
        } else {
            // Fallback: шукаємо за токеном
            const sessionResult = sessions.findByToken(token);
            sessionData = sessionResult ? sessionResult.data : null;
        }
        
        console.log('Found session data:', sessionData);
        if (sessionData && isTokenExpiringSoon(sessionData)) {
            console.log('Token is expiring soon, attempting refresh...');

            if (sessionData.refreshToken) {
                console.log('Refreshing token...');
                try {
                    const newTokens = await refreshAuth0Token(sessionData.refreshToken);
                    console.log(newTokens, 'new tokenc');

                    sessionData.accessToken = newTokens.access_token;
                    sessionData.refreshToken = newTokens.refresh_token || sessionData.refreshToken;
                    sessionData.idToken = newTokens.id_token;
                    sessionData.tokenCreatedAt = Date.now();
                    sessionData.tokenExpiresIn = newTokens.expires_in;

                    // Оновлюємо сесію з новими токенами
                    if (sessionId) {
                        sessions.set(sessionId, sessionData);
                    } else if (sessionResult) {
                        sessions.set(sessionResult.sessionId, sessionData);
                    }

                    res.set('X-New-Token', newTokens.access_token);

                    console.log('Token refreshed successfully');
                } catch (error) {
                    console.error('Failed to refresh token:', error.message);
                }
            }
        }

        // Зашифровуємо payload перед збереженням у сесії
        let encryptedPayload = null;
        if (verifiedToken) {
            try {
                encryptedPayload = encryptPayload(verifiedToken);
                console.log('JWT payload encrypted successfully');
            } catch (error) {
                console.error('Failed to encrypt payload:', error.message);
                return res.status(500).json({
                    error: 'Internal server error',
                    message: 'Failed to encrypt token payload'
                });
            }
        }

        req.session = {
            auth0Token: token,
            isAuth0: true,
            encryptedTokenPayload: encryptedPayload // Зберігаємо зашифрований payload
        };
        return next();
    }

    if (sessionId) {
        currentSession = sessions.get(sessionId);
        if (!currentSession) {
            currentSession = {};
            sessionId = sessions.init(res);
        }
    } else {
        sessionId = sessions.init(res);
    }

    req.session = currentSession;
    req.sessionId = sessionId;

    onFinished(req, () => {
        const currentSession = req.session;
        const sessionId = req.sessionId;
        sessions.set(sessionId, currentSession);
    });

    next();
});

function getDecryptedPayload(session) {
    if (!session || !session.encryptedTokenPayload) {
        return null;
    }
    
    try {
        const decrypted = decryptPayload(session.encryptedTokenPayload);
        return decrypted;
    } catch (error) {
        console.error('Failed to decrypt payload from session:', error.message);
        return null;
    }
}

app.get('/', (req, res) => {
    if (req.session.isAuth0 && req.session.auth0Token) {
        // Відправляємо тільки зашифрований payload, не розшифровуємо на клієнт
        return res.json({
            username: 'Auth0 User',
            logout: 'http://localhost:3000/logout',
            // Відправляємо зашифрований payload замість незашифрованого токена
            encryptedTokenPayload: req.session.encryptedTokenPayload || null
        });
    }

    if (req.session.username) {
        return res.json({
            username: req.session.username,
            logout: 'http://localhost:3000/logout'
        });
    }

    res.sendFile(path.join(__dirname + '/index.html'));
});

app.get('/logout', (req, res) => {
    sessions.destroy(req, res);
    res.redirect('/');
});

app.post('/api/login', async (req, res) => {
    const {login, password} = req.body;

    try {
        const auth0Response = await authenticateWithAuth0(login, password);

        const sessionId = sessions.init(res);
        
        // Зашифровуємо payload JWT токена, якщо токен має формат JWT
        let encryptedAccessTokenPayload = null;
        let encryptedIdTokenPayload = null;
        
        if (isJWTFormat(auth0Response.access_token)) {
            try {
                const decodedAccessToken = jwt.decode(auth0Response.access_token, { complete: true });
                if (decodedAccessToken && decodedAccessToken.payload) {
                    encryptedAccessTokenPayload = encryptPayload(decodedAccessToken.payload);
                    console.log('Access token payload encrypted successfully');
                }
            } catch (error) {
                console.error('Failed to encrypt access token payload:', error.message);
            }
        }
        
        if (isJWTFormat(auth0Response.id_token)) {
            try {
                const decodedIdToken = jwt.decode(auth0Response.id_token, { complete: true });
                if (decodedIdToken && decodedIdToken.payload) {
                    encryptedIdTokenPayload = encryptPayload(decodedIdToken.payload);
                    console.log('ID token payload encrypted successfully');
                }
            } catch (error) {
                console.error('Failed to encrypt ID token payload:', error.message);
            }
        }
        
        sessions.set(sessionId, {
            accessToken: auth0Response.access_token,
            refreshToken: auth0Response.refresh_token,
            idToken: auth0Response.id_token,
            isAuth0: true,
            tokenCreatedAt: Date.now(),
            tokenExpiresIn: auth0Response.expires_in,
            encryptedAccessTokenPayload: encryptedAccessTokenPayload,
            encryptedIdTokenPayload: encryptedIdTokenPayload
        });

        // Відправляємо токени для використання клієнтом (потрібні для Authorization header)
        // Payload зашифрований і зберігається в сесії на сервері
        res.json({
            access_token: auth0Response.access_token,
            id_token: auth0Response.id_token,
            refresh_token: auth0Response.refresh_token,
            token_type: auth0Response.token_type,
            expires_in: auth0Response.expires_in,
            scope: auth0Response.scope,
            session_id: sessionId,
            // Додатково відправляємо зашифровані payload (опціонально)
            encryptedAccessTokenPayload: encryptedAccessTokenPayload,
            encryptedIdTokenPayload: encryptedIdTokenPayload
        });
    } catch (error) {
        console.error('Auth0 login failed:', error.message);

        res.status(401).json({error: 'Invalid credentials'});
    }
});

app.post('/api/register', async (req, res) => {
    const {email, password, name} = req.body;

    if (!email || !password || !name) {
        return res.status(400).json({error: 'Email, password, and name are required'});
    }

    try {
        const newUser = await createAuth0User(email, password, name);
        res.json({
            message: 'User created successfully',
            user: {
                id: newUser.user_id,
                email: newUser.email,
                name: newUser.name
            }
        });
    } catch (error) {
        console.error('User creation failed:', error.message);
        res.status(400).json({
            error: 'Failed to create user',
            details: error.response?.data?.message || error.message
        });
    }
});

app.post('/api/refresh-token', async (req, res) => {
    const {refresh_token} = req.body;

    if (!refresh_token) {
        return res.status(400).json({error: 'Refresh token is required'});
    }

    try {
        const newTokens = await refreshAuth0Token(refresh_token);
        res.json({
            access_token: newTokens.access_token,
            id_token: newTokens.id_token,
            refresh_token: newTokens.refresh_token || refresh_token,
            token_type: newTokens.token_type,
            expires_in: newTokens.expires_in
        });
    } catch (error) {
        console.error('Token refresh failed:', error.message);
        res.status(401).json({
            error: 'Failed to refresh token',
            details: error.response?.data?.message || error.message
        });
    }
});

app.listen(port, () => {
    console.log(`Example app listening on port ${port}`)
})
