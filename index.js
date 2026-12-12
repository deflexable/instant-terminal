import express from 'express';
import cors from 'cors';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { one_hour, one_mb, one_minute, one_year } from './values.js';
import { BASE_URL, CORS_ORIGIN, IS_DEV, PORT, TERMINAL_PASSCODE, TERMINAL_SHELL, useRequestIpAssigner } from './env.js';
import { Server } from "socket.io";
import { createServer } from 'http';
import { spawn as EmulateTerminal } from 'node-pty';
import { base64ToUint8, initE2E, uint8ToBase64 } from './app/e2e.js';
import nacl from 'tweetnacl-functional';
import './app/terminal-env.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const app_dir = join(__dirname, 'app');
const LoginDDOS = {};
const rateLimiter = { maxCalls: 5, millis: one_minute * 10 };
const TerminalCleanupTimeout = one_hour * 6;

const NO_CACHE_HEADER = {
    'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate'
};

const app = express();
app.disable("x-powered-by");

app.use(cors({ origin: CORS_ORIGIN }));
app.use(express.json({ limit: '100mb' }));
app.use(useRequestIpAssigner);

// handle login here
app.use((req, res, next) => {
    if (IS_DEV) console.log(req.url);

    const doNoCache = () => res.set(NO_CACHE_HEADER);

    if (req.path === '/robots.txt') {
        res.status(200).send(`User-agent: *\nDisallow: /`);
        return;
    }

    if (req.path === '/favicon.ico') {
        res.sendFile(`${app_dir}${req.path}`);
        return;
    }

    if (req.path === '/auth') {
        doNoCache();
        res.sendFile(`${app_dir}/auth.html`, { cacheControl: false });
        return;
    }

    if (req.path === '/login' || req.path === '/elogin') {
        doNoCache();
        const ipAddress = `${req.cip}`;

        if (LoginDDOS[ipAddress]) {
            if (++LoginDDOS[ipAddress] > rateLimiter.maxCalls) {
                res.sendStatus(429);
                return;
            }
        } else {
            LoginDDOS[ipAddress] = 1;

            setTimeout(() => {
                if (LoginDDOS[ipAddress]) delete LoginDDOS[ipAddress];
            }, rateLimiter.millis)
        }

        if (req.path === '/login') {
            if (req.body?.password === TERMINAL_PASSCODE) {
                res.cookie('secure-key', TERMINAL_PASSCODE, {
                    httpOnly: true,  // Prevent JavaScript access to the cookie
                    secure: false,    // Send cookie only over HTTPS
                    sameSite: true, // Ensure the cookie is only sent for requests to the same site
                    maxAge: one_year
                }).setHeader('Access-Control-Allow-Credentials', 'true')
                    .sendStatus(200);
            } else res.status(500).send('Incorrect passcode provided, please try again');
            return;
        }

        const { data, pub } = req.body;
        const pubUint8 = base64ToUint8(pub);
        const password = decrypt(data, pubUint8);
        const responseData = {};

        if (password === TERMINAL_PASSCODE) {
            responseData.error = false;
            responseData.message = 'Correct passcode provided, proceed with task';
        } else {
            responseData.error = true;
            responseData.message = 'Incorrect passcode provided, please try again';
        }

        res.status(200).send(encrypt(JSON.stringify(responseData), pubUint8));
        return;
    }

    if (req.path === '/pub') {
        res.status(200).send(uint8ToBase64(pair.publicKey));
        return;
    }

    if (req.path === '/') {
        doNoCache();
        res.sendFile(`${app_dir}/index.html`, { cacheControl: false });
        return;
    }

    if (req.url.startsWith('/node_modules/')) {
        res.sendFile(join(__dirname, req.url));
        return;
    }
    next();
});

app.use(express.static(app_dir, {
    immutable: true,
    cacheControl: !IS_DEV,
    maxAge: '1y',
    extensions: ['html']
}));

const server = createServer(app);
const io = new Server(server, {
    pingTimeout: 4000,
    pingInterval: 1700,
    cors: { origin: CORS_ORIGIN },
    maxHttpBufferSize: one_mb * 100
});

const makeTerminal = () =>
    EmulateTerminal(TERMINAL_SHELL, [], {
        name: 'xterm-256color',
        cols: globalThis.TERMINAL_COL,
        rows: globalThis.TERMINAL_ROW,
        cwd: process.env.HOME,
        env: process.env
    });

/**
 * @type {import('node-pty').IPty}
 */
let terminal;
let residueLines = '';
let terminalKillTimer;
let terminalInstances = 0;

const { encrypt, decrypt, pair } = initE2E(nacl);

io.on('connection', socket => {
    const { 'secure-key': secureKey } = extractCookies(socket.handshake);
    let { pubKey } = socket.handshake.auth;
    const isSecure = !pubKey;

    if (isSecure && secureKey !== TERMINAL_PASSCODE) {
        console.error('unauthorized socket connection handshake', socket.handshake);
        socket.emit('invalid_auth');
        setTimeout(() => {
            socket.disconnect();
        }, 1000);
        return;
    }

    if (pubKey) pubKey = base64ToUint8(pubKey);

    clearTimeout(terminalKillTimer);

    ++terminalInstances;
    if (!terminal) {
        terminal = makeTerminal();
        terminal.onData(line => {
            residueLines += line;
        });
        terminal.onExit((e) => {
            console.log('terminal onExit err:', e);
            terminal = undefined;
            residueLines = '';
        });
    }

    if (pubKey) socket.emit('e2e_exchange', uint8ToBase64(pair.publicKey));
    const initPromise = socket.emitWithAck('mount_terminal', pubKey ? encrypt(residueLines, pubKey) : residueLines);

    const listener =
        terminal.onData(async line => {
            if (initPromise) await initPromise;
            socket.emit('write_client_terminal', pubKey ? encrypt(line, pubKey) : line);
        });

    socket.on('write_server_terminal', data => {
        if (pubKey) {
            const [result, pass] = JSON.parse(decrypt(data, pubKey));

            if (pass !== TERMINAL_PASSCODE) {
                socket.emit('invalid_auth');
                return;
            }

            terminal.write(result);
        } else terminal.write(data);
    });

    socket.on('disconnect', () => {
        if (!--terminalInstances)
            terminalKillTimer =
                setTimeout(() => {
                    terminal.kill();
                    terminal = undefined;
                }, TerminalCleanupTimeout);
        listener.dispose();
    });
});

server.listen(PORT, () => {
    console.log(`Terminal GUI listening at port ${PORT}, please visit ${BASE_URL}`);
});

// error handler
app.use((err, req, res, next) => {
    console.log('Terminal GUI error', err);
    const error = {
        errmsg: err.errmsg,
        name: err.name,
    };
    return res.status(500).send(error);
});

function extractCookies(req) {
    const { cookie } = req.headers;
    return Object.fromEntries(
        (cookie || '').split('; ')
            .map(c => c.split('=')
                .map(decodeURIComponent))
    );
}