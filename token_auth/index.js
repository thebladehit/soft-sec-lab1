const uuid = require('uuid');
const express = require('express');
const onFinished = require('on-finished');
const bodyParser = require('body-parser');
const path = require('path');
const port = 3000;
const fs = require('fs');
const axios = require('axios');
const jwt = require('jsonwebtoken');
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

    req.session = currentSession;
    req.sessionId = sessionId;

    onFinished(req, () => {
        const currentSession = req.session;
        const sessionId = req.sessionId;
        sessions.set(sessionId, currentSession);
    });

    next();
});

app.get('/', (req, res) => {
    if (req.session.isAuth0 && req.session.auth0Token) {
        return res.json({
            username: 'Auth0 User',
            logout: 'http://localhost:3000/logout',
            auth0Token: req.session.auth0Token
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
        sessions.set(sessionId, {
            accessToken: auth0Response.access_token,
            refreshToken: auth0Response.refresh_token,
            idToken: auth0Response.id_token,
            isAuth0: true,
            tokenCreatedAt: Date.now(),
            tokenExpiresIn: auth0Response.expires_in
        });

        res.json({
            access_token: auth0Response.access_token,
            id_token: auth0Response.id_token,
            refresh_token: auth0Response.refresh_token,
            token_type: auth0Response.token_type,
            expires_in: auth0Response.expires_in,
            scope: auth0Response.scope,
            session_id: sessionId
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
