const uuid = require('uuid');
const express = require('express');
const onFinished = require('on-finished');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const path = require('path');
const port = 3000;
const fs = require('fs');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const auth0Config = require('./auth0-config');

const app = express();
app.use(cookieParser());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({extended: true}));

const AUTH0_DOMAIN = auth0Config.AUTH0_DOMAIN;
const AUTH0_CLIENT_ID = auth0Config.AUTH0_CLIENT_ID;
const AUTH0_CLIENT_SECRET = auth0Config.AUTH0_CLIENT_SECRET;
const REDIRECT_URI = auth0Config.REDIRECT_URI;

async function refreshAuth0Token(refreshToken) {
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

function isTokenExpiringSoon(sessionData, thresholdSeconds = 300) {
    try {
        if (!sessionData || !sessionData.tokenCreatedAt || !sessionData.tokenExpiresIn) {
            return false;
        }
        
        const now = Date.now();
        const tokenCreatedAt = sessionData.tokenCreatedAt;
        const tokenExpiresIn = sessionData.tokenExpiresIn * 1000;
        
        const timeElapsed = now - tokenCreatedAt;
        const timeUntilExpiry = tokenExpiresIn - timeElapsed;

        return timeUntilExpiry <= (thresholdSeconds * 1000);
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
    let sessionId = req.get('Authorization') || req.query.session_id || req.cookies?.session_id;

    const authHeader = req.get('Authorization');
    if (authHeader && authHeader.startsWith('Bearer ')) {
        const token = authHeader.substring(7);
        const sessionIdFromHeader = req.get('X-Session-ID') || req.query.session_id || req.cookies?.session_id;
        
        let sessionData = null;
        if (sessionIdFromHeader) {
            sessionData = sessions.get(sessionIdFromHeader);
        } else {
            const sessionResult = sessions.findByToken(token);
            sessionData = sessionResult ? sessionResult.data : null;
        }
        
        if (sessionData && isTokenExpiringSoon(sessionData) && sessionData.refreshToken) {
            try {
                const newTokens = await refreshAuth0Token(sessionData.refreshToken);
                sessionData.accessToken = newTokens.access_token;
                sessionData.refreshToken = newTokens.refresh_token || sessionData.refreshToken;
                sessionData.idToken = newTokens.id_token;
                sessionData.tokenCreatedAt = Date.now();
                sessionData.tokenExpiresIn = newTokens.expires_in;

                if (sessionIdFromHeader) {
                    sessions.set(sessionIdFromHeader, sessionData);
                } else if (sessionResult) {
                    sessions.set(sessionResult.sessionId, sessionData);
                }

                res.set('X-New-Token', newTokens.access_token);
            } catch (error) {
                console.error('Failed to refresh token:', error.message);
            }
        }

        req.session = {
            auth0Token: token,
            isAuth0: true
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

    if (currentSession && currentSession.accessToken) {
        currentSession.isAuth0 = true;
    }

    req.session = currentSession;
    req.sessionId = sessionId;

    onFinished(req, () => {
        sessions.set(req.sessionId, req.session);
    });

    next();
});

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname + '/index.html'));
});

app.get('/api/user', (req, res) => {
    const sessionData = req.session;
    
    if (sessionData && sessionData.isAuth0 && sessionData.idToken) {
        try {
            const decoded = jwt.decode(sessionData.idToken);
            return res.json({
                username: decoded?.name || decoded?.email || 'Auth0 User',
                logout: 'http://localhost:3000/logout',
                idToken: sessionData.idToken,
                userInfo: {
                    sub: decoded?.sub,
                    email: decoded?.email,
                    name: decoded?.name,
                    picture: decoded?.picture
                }
            });
        } catch (e) {
            console.error('Error decoding id_token:', e);
        }
    }

    if (sessionData && sessionData.isAuth0 && sessionData.accessToken) {
        try {
            const decoded = jwt.decode(sessionData.accessToken);
            return res.json({
                username: decoded?.name || decoded?.email || 'Auth0 User',
                logout: 'http://localhost:3000/logout',
                accessToken: sessionData.accessToken
            });
        } catch (e) {
            console.error('Error decoding access_token:', e);
        }
    }

    res.status(401).json({ error: 'Not authenticated' });
});

app.get('/callback', async (req, res) => {
    const { code, error } = req.query;

    if (error) {
        console.error('Auth0 authorization error:', error);
        return res.status(401).send(`Authorization failed: ${error}`);
    }

    if (!code) {
        return res.status(400).send('Authorization code is missing');
    }

    try {
        const tokenRequestData = {
            grant_type: 'authorization_code',
            client_id: AUTH0_CLIENT_ID,
            code: code,
            redirect_uri: REDIRECT_URI
        };
        
        if (AUTH0_CLIENT_SECRET && AUTH0_CLIENT_SECRET !== 'YOUR_CLIENT_SECRET_HERE') {
            tokenRequestData.client_secret = AUTH0_CLIENT_SECRET;
        }
        
        const tokenResponse = await axios.post(`https://${AUTH0_DOMAIN}/oauth/token`, tokenRequestData, {
            headers: {
                'Content-Type': 'application/json'
            }
        });

        const auth0Response = tokenResponse.data;

        const sessionId = sessions.init(res);
        sessions.set(sessionId, {
            accessToken: auth0Response.access_token,
            refreshToken: auth0Response.refresh_token,
            idToken: auth0Response.id_token, // User token отриманий через Authorization Code Grant
            isAuth0: true,
            tokenCreatedAt: Date.now(),
            tokenExpiresIn: auth0Response.expires_in
        });

        res.cookie('session_id', sessionId, { httpOnly: true });
        res.redirect('/');
    } catch (error) {
        console.error('Token exchange error:', {
            status: error.response?.status,
            data: error.response?.data,
            message: error.message
        });
        const errorMessage = error.response?.data?.error_description || error.response?.data?.error || error.message;
        res.status(401).send(`Token exchange failed: ${errorMessage}`);
    }
});

app.get('/auth/login', (req, res) => {
    const authUrl = `https://${AUTH0_DOMAIN}/authorize?` +
        `client_id=${encodeURIComponent(AUTH0_CLIENT_ID)}&` +
        `redirect_uri=${encodeURIComponent(REDIRECT_URI)}&` +
        `response_type=code&` +
        `response_mode=query&` +
        `scope=openid profile email`;
    
    res.redirect(authUrl);
});

app.get('/logout', (req, res) => {
    sessions.destroy(req, res);
    res.clearCookie('session_id');
    res.redirect('/');
});

app.listen(port, () => {
    console.log(`Server listening on port ${port}`);
});
