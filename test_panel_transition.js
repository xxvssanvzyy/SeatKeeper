/* Browser-only QA using intercepted responses and an isolated headless Edge/Chrome profile.
   Run with Node 22+ from this directory or set PANEL_QA_BROWSER to an absolute path. */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: sleep } = require('node:timers/promises');

const html = fs.readFileSync(path.join(__dirname, 'payload', 'ui.html'), 'utf8');
const panelImage = fs.readFileSync(path.join(__dirname, 'payload', 'icon-256.png')).toString('base64');
const withBridge = html.replace('<script>', `<script>
    (() => {
        const bridge=new EventTarget();
        const messages=[];
        bridge.postMessage=message=>messages.push(structuredClone(message));
        if(!window.chrome)Object.defineProperty(window,'chrome',{value:{},configurable:true});
        Object.defineProperty(window.chrome,'webview',{value:bridge,configurable:true});
        window.fixtureBridge={messages,reply:data=>bridge.dispatchEvent(new MessageEvent('message',{data}))};
    })();`);
const roots = ['ProgramFiles(x86)', 'ProgramFiles', 'LOCALAPPDATA'].map(name => process.env[name]).filter(Boolean);
const browser = [process.env.PANEL_QA_BROWSER,
    ...roots.map(root => path.join(root, 'Microsoft', 'Edge', 'Application', 'msedge.exe')),
    ...roots.map(root => path.join(root, 'Google', 'Chrome', 'Application', 'chrome.exe')),
].find(candidate => candidate && fs.existsSync(candidate));
assert(browser, 'Set PANEL_QA_BROWSER to the Edge or Chrome executable.');

let fitRequests = [];
let schedules = [];
let savedSchedules;
let networkName = 'Fixture Wi-Fi';
let panelStatus = { phase: 'PRESENT', error: '' };
let child;
let socket;
const profileParent = fs.realpathSync(os.tmpdir());
const profile = fs.mkdtempSync(path.join(profileParent, 'sentinel-panel-qa-'));

async function until(read, description, timeout = 5000) {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
        const result = await read();
        if (result) return result;
        await sleep(25);
    }
    assert.fail(`Timed out waiting for ${description}`);
}

function intercepted(body, mime, responseCode = 200) {
    return {
        responseCode,
        responseHeaders: [{ name: 'Content-Type', value: `${mime}; charset=utf-8` }, { name: 'Cache-Control', value: 'no-store' }],
        body: Buffer.from(body).toString('base64'),
    };
}

function json(value, status = 200) {
    return intercepted(JSON.stringify(value), 'application/json', status);
}

async function route(request) {
    const url = new URL(request.url);
    const pathname = url.pathname;
    if (pathname === '/') {
        return intercepted(url.searchParams.has('testBridge') ? withBridge : html, 'text/html');
    } else if (pathname === '/api/panel-state') {
        return json({
            version: 'qa', status: panelStatus, log: ['本地测试日志'], startup: false,
            config: {
                phone_ip: '192.0.2.31', phone_name: '测试手机', current_ssid: networkName,
                away_seconds: 30, pre_lock_delay: 5, schedules, lock_strategy: 'compatible',
                paused: false, muted: false, auto_clean: true,
            },
        });
    } else if (pathname === '/api/current-network') {
        return json({ ok: true, ssid: networkName });
    } else if (pathname === '/api/settings') {
        const change = JSON.parse(request.postData);
        if (Array.isArray(change.schedules)) {
            savedSchedules = change.schedules;
            schedules = savedSchedules.map((item, index) => ({ id: `test-${index}`, ...item, next: Date.UTC(2026, 11, 14, 4, 25)/1000 }));
        }
        return json({ ok: true, config: { schedules } });
    } else if (pathname === '/api/pair/interfaces') {
        return json({ ok: true, interfaces: [{ ip: '192.0.2.1', name: 'Fixture adapter' }] });
    } else if (pathname === '/api/pair/start') {
        return json({ ok: true, pair_id: 'fixture', state: 'waiting', seconds: 120, qr_png: panelImage });
    } else if (pathname === '/api/pair/status') {
        return json({ ok: true, pair_id: 'fixture', state: 'waiting', seconds: 119 });
    } else if (pathname === '/api/pair/cancel') {
        return json({ ok: true });
    } else if (pathname === '/api/fit') {
        fitRequests.push(JSON.parse(request.postData));
        return json({ ok: false, msg: 'Panel sizing must use the embedded bridge' }, 500);
    } else {
        return json({}, 404);
    }
}

async function connectBrowser() {
    child = spawn(browser, [
        '--headless=new', '--disable-gpu', '--disable-background-networking', '--no-first-run',
        '--no-default-browser-check', '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
        `--user-data-dir=${profile}`, 'about:blank',
    ], { stdio: 'ignore', windowsHide: true });
    let launchError;
    child.on('error', error => { launchError = error; });
    const endpoint = await until(() => {
        if (launchError) throw launchError;
        if (child.exitCode !== null) throw Error(`Browser exited with code ${child.exitCode}`);
        try {
            const [port, url] = fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split(/\r?\n/);
            return url && `ws://127.0.0.1:${Number(port)}${url}`;
        } catch { return null; }
    }, 'headless browser debugging port', 12000);
    socket = new WebSocket(endpoint);
    await once(socket, 'open');
    const pending = new Map();
    const listeners = new Map();
    let messageId = 0;
    function failWaiting(error) {
        for (const handle of pending.values()) handle({ error });
        pending.clear();
    }
    child.on('error', failWaiting);
    child.on('exit', code => failWaiting(Error(`Browser exited with code ${code}`)));
    socket.addEventListener('message', event => {
        const message = JSON.parse(event.data);
        if (pending.has(message.id)) {
            pending.get(message.id)(message);
            pending.delete(message.id);
        } else if (listeners.has(message.method)) {
            listeners.get(message.method)(message.params);
        }
    });
    function command(method, params = {}, sessionId) {
        const id = ++messageId;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                pending.delete(id);
                reject(Error(`${method} timed out`));
            }, 8000);
            pending.set(id, message => {
                clearTimeout(timer);
                if (message.error) reject(Error(message.error.message));
                else resolve(message.result);
            });
            socket.send(JSON.stringify({ id, method, params, sessionId }));
        });
    }
    return { command, on: (method, callback) => listeners.set(method, callback) };
}

async function run() {
    const origin = 'http://127.0.0.1:8777';
    const connection = await connectBrowser();
    const { targetInfos } = await connection.command('Target.getTargets');
    const target = targetInfos.find(item => item.type === 'page');
    assert(target, 'headless page target missing');
    const { sessionId } = await connection.command('Target.attachToTarget', { targetId: target.targetId, flatten: true });
    const cdp = (method, params) => connection.command(method, params, sessionId);
    const setViewport = height => cdp('Emulation.setDeviceMetricsOverride', {
        width: 540, height, deviceScaleFactor: 1, mobile: false,
    });
    connection.on('Fetch.requestPaused', async ({ requestId, request }) => {
        let response;
        try { response = await route(request); }
        catch (error) { response = json({ msg: String(error) }, 500); }
        await cdp('Fetch.fulfillRequest', { requestId, ...response }).catch(() => {});
    });
    await cdp('Fetch.enable', { patterns: [{ urlPattern: `${origin}/*` }] });
    const evaluate = async expression => {
        const response = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
        if (response.exceptionDetails) throw Error(response.exceptionDetails.exception?.description || response.exceptionDetails.text);
        return response.result.value;
    };
    async function snapshotImage(name) {
        const destination = process.env.PANEL_QA_SCREENSHOTS;
        if (!destination) return;
        const target = path.join(destination, name);
        await sleep(160);
        const capture = await cdp('Page.captureScreenshot', { format: 'png' });
        fs.writeFileSync(target, Buffer.from(capture.data, 'base64'));
    }
    async function load(query, reducedMotion) {
        await setViewport(740);
        await cdp('Emulation.setEmulatedMedia', { features: [{
            name: 'prefers-reduced-motion', value: reducedMotion ? 'reduce' : 'no-preference',
        }] });
        const loaded = await cdp('Page.navigate', { url: `${origin}/${query}` });
        assert(!loaded.errorText, loaded.errorText);
        await until(() => evaluate(`location.search===${JSON.stringify(query)} && document.readyState==='complete' && document.querySelector('#status')?.textContent.includes('手机在线')`), 'initial status');
        fitRequests = [];
    }
    const click = id => evaluate(`document.getElementById(${JSON.stringify(id)}).click()`);
    async function expectTab(id) {
        await until(() => evaluate(`(() => {
            const wanted=${JSON.stringify(id)};
            const visible=[...document.querySelectorAll('[role=tabpanel]')].filter(p=>
                !p.hidden&&!p.inert&&p.getClientRects().length&&getComputedStyle(p).visibility==='visible');
            const selected=[...document.querySelectorAll('[role=tab][aria-selected=true]')];
            return !document.querySelector('#drawer.switching')&&visible.length===1&&visible[0].id===wanted&&
                selected.length===1&&selected[0].getAttribute('aria-controls')===wanted;
        })()`), `${id} panel to be the only selected and visible panel`);
    }

    const getBridgeCount = () => evaluate('window.fixtureBridge?.messages.length||0');
    async function nextFit(index, animate, modal = false) {
        const request = await until(() => evaluate(`window.fixtureBridge?.messages.slice(${index}).find(m=>m.type==='fit'&&m.animate===${animate}&&Boolean(m.modal)===${modal})`),
            `${animate ? 'animated' : 'initial'} native ${modal ? 'modal ' : ''}fit request`);
        assert(Number.isInteger(request.id), 'native fit needs a numeric request id');
        assert(Number.isFinite(request.height) && request.height > 0, 'native fit needs a positive height');
        assert.equal(request.scale, 1, 'native fit forwards CSS pixel scale');
        return request;
    }
    const nativeAck = (id, handled = true) => evaluate(`window.fixtureBridge.reply(${JSON.stringify({ type: 'fit-done', id, handled })})`);
    const snapshot = () => evaluate(`(() => {
        const root=document.documentElement, drawer=document.querySelector('#drawer');
        const content=document.querySelector('#drawerContent');
        const tab=document.querySelector('[role=tab][aria-selected=true]');
        const pane=document.getElementById(tab.getAttribute('aria-controls'));
        return {
            selected:pane.id, viewportHeight:innerHeight,
            widths:[innerWidth,root.clientWidth,document.body.getBoundingClientRect().width,drawer.getBoundingClientRect().width],
            accessible:!pane.hidden&&!pane.closest('[inert]')&&getComputedStyle(pane).visibility==='visible',
            switching:drawer.classList.contains('switching'),
            inert:content.inert, resizeFlag:root.hasAttribute('data-panel-resizing'),
            overlay:!!document.querySelector('#drawerSurface'), cssAnimation:drawer.getAnimations({subtree:true}).length,
        };
    })()`);
    function expectPending(state, panelName, widths) {
        assert.equal(state.selected, panelName, 'new tab selection stays visible');
        assert.deepEqual(state.widths, widths, 'native height change must preserve all page widths');
        assert(state.switching && state.inert && state.resizeFlag && !state.accessible, 'destination controls must wait for native ACK');
        assert(!state.overlay && !state.cssAnimation, 'page must not draw an artificial animated drawer');
    }
    async function dialogState(id, controlId) {
        return evaluate(`(() => {
            const dialog=document.getElementById(${JSON.stringify(id)}), control=document.getElementById(${JSON.stringify(controlId)});
            const box=dialog.getBoundingClientRect();
            return {
                open:dialog.open,
                available:dialog.open&&!control.closest('[inert]')&&control.getClientRects().length>0&&getComputedStyle(control).visibility==='visible',
                fits:box.top>=0&&box.bottom<=innerHeight+1,
            };
        })()`);
    }
    async function pressRadio(group, value, key, code) {
        const selector = `[name="${group}"][value="${value}"]`;
        assert.equal(await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus();document.activeElement.value`), value);
        const event = { key, code: key, windowsVirtualKeyCode: code, nativeVirtualKeyCode: code };
        await cdp('Input.dispatchKeyEvent', { ...event, type: 'rawKeyDown' });
        await cdp('Input.dispatchKeyEvent', { ...event, type: 'keyUp' });
    }
    const checkedRadio = group => evaluate(`document.querySelector('[name="${group}"]:checked')?.value`);
    async function ordinaryPage(query) {
        await load(query, false);
        await click('tab-lock');
        const immediate = await snapshot();
        assert.equal(immediate.selected, 'lock');
        assert(immediate.accessible && !immediate.switching && !immediate.resizeFlag, 'ordinary browser must reveal the new pane immediately');
        assert(!immediate.overlay && !immediate.cssAnimation, 'ordinary browser must not fake a native window');
    }

    await ordinaryPage('?test=plain');
    await evaluate(`(() => {
        const tab=document.querySelector('#tab-lock');
        tab.focus();
        tab.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true,cancelable:true}));
    })()`);
    await expectTab('log');
    assert.equal(await evaluate('document.activeElement.id'), 'tab-log');
    assert.equal(fitRequests.length, 0, 'plain browser must not request native fit by HTTP');
    await ordinaryPage('?native=1&test=missing-bridge');
    assert.equal(fitRequests.length, 0, 'browser without a bridge stays ordinary even with a native query');
    await click('addSchedule');
    await until(async () => (await dialogState('scheduleDialog', 'schStrategy')).available, 'schedule editor in the browser');
    await pressRadio('schedule-target', 'compatible', 'ArrowRight', 39);
    assert.equal(await checkedRadio('schedule-target'), 'desktop', 'native target radio group must respond to the keyboard');
    await pressRadio('schedule-repeat', 'daily', 'ArrowRight', 39);
    assert.equal(await checkedRadio('schedule-repeat'), 'weekly', 'native recurrence radio group must respond to the keyboard');
    assert.equal(await evaluate(`document.querySelector('#schDays').hidden`), false, 'weekly selection must reveal weekdays');
    await click('schWorkdays');
    await evaluate(`(() => {
        const time=document.querySelector('#schTime');time.value='12:25';time.dispatchEvent(new Event('input',{bubbles:true}));
    })()`);
    await snapshotImage('schedule-editor.png');
    await click('submitSchedule');
    await until(() => savedSchedules?.length, 'saved schedule request');
    assert.equal(savedSchedules[0].strategy, 'desktop');
    assert.equal(savedSchedules[0].repeat, 'weekly');
    assert.equal(savedSchedules[0].time, '12:25');
    assert.deepEqual(savedSchedules[0].weekdays, [1, 2, 3, 4, 5]);
    await until(async () => !(await dialogState('scheduleDialog', 'schStrategy')).open, 'saved editor to close');
    assert.equal(await evaluate(`document.querySelectorAll('#scheduleList .schedule-row').length`), 1);
    assert.match(await evaluate(`document.querySelector('#scheduleList .schedule-details small').textContent`), /下次/);
    await snapshotImage('schedule-list.png');
    await evaluate(`document.querySelector('#scheduleList .schedule-open').click()`);
    await until(async () => (await dialogState('scheduleDialog', 'schStrategy')).available, 'existing schedule to open for editing');
    assert.equal(await checkedRadio('schedule-target'), 'desktop');
    assert.equal(await checkedRadio('schedule-repeat'), 'weekly');
    await pressRadio('schedule-repeat', 'weekly', 'ArrowRight', 39);
    assert.equal(await checkedRadio('schedule-repeat'), 'once');
    assert.equal(await evaluate(`document.querySelector('#schDateOptions').hidden`), false, 'one-off recurrence must reveal the date control');
    await click('cancelSchedule');
    await until(async () => !(await dialogState('scheduleDialog', 'schStrategy')).open, 'editing cancellation');
    assert.equal(savedSchedules[0].repeat, 'weekly', 'cancel must preserve the saved recurrence');
    schedules = [];

    await load('?native=1&testBridge=1', false);
    const initial = await nextFit(0, false);
    await setViewport(initial.height);
    await nativeAck(initial.id);
    await expectTab('general');
    const baseline = await snapshot();
    const offset = await getBridgeCount();
    await click('tab-lock');
    const expansion = await nextFit(offset, true);
    assert(expansion.height > baseline.viewportHeight + 20, 'fixture must exercise a material window expansion');
    expectPending(await snapshot(), 'lock', baseline.widths);
    await nativeAck(expansion.id + 10000);
    expectPending(await snapshot(), 'lock', baseline.widths);
    for (const amount of [0.2, 0.5, 0.85, 1]) {
        const height = Math.round(baseline.viewportHeight + (expansion.height - baseline.viewportHeight) * amount);
        await setViewport(height);
        const intermediate = await snapshot();
        expectPending(intermediate, 'lock', baseline.widths);
        assert.equal(intermediate.viewportHeight, height, 'bridge fixture must actually change the viewport height');
        assert.equal(await evaluate(`(() => {
            const button=document.querySelector('#addSchedule');button.focus();return document.activeElement===button;
        })()`), false, 'hidden tab controls must be unfocusable during native resizing');
    }
    await nativeAck(expansion.id);
    await expectTab('lock');
    const expanded = await snapshot();
    assert.deepEqual(expanded.widths, baseline.widths);
    assert(!expanded.resizeFlag && !expanded.inert && expanded.accessible);

    const reverseOffset = await getBridgeCount();
    await click('tab-general');
    const contraction = await nextFit(reverseOffset, true);
    assert(contraction.height < expansion.height - 20, 'fixture must exercise a material window contraction');
    await setViewport(Math.round((contraction.height + expansion.height) / 2));
    expectPending(await snapshot(), 'general', baseline.widths);
    const latestOffset = await getBridgeCount();
    await click('tab-log');
    const latest = await nextFit(latestOffset, true);
    assert.notEqual(latest.id, contraction.id, 'rapid switch must supersede the previous native fit');
    await nativeAck(contraction.id);
    expectPending(await snapshot(), 'log', baseline.widths);
    await setViewport(latest.height);
    await nativeAck(latest.id);
    await expectTab('log');
    assert.deepEqual((await snapshot()).widths, baseline.widths);

    const rejectedOffset = await getBridgeCount();
    await click('tab-general');
    const rejected = await nextFit(rejectedOffset, true);
    await nativeAck(rejected.id, false);
    await expectTab('general');
    assert.equal(fitRequests.length, 0, 'native WebView must use only its message bridge');

    await load('?native=1&testBridge=1&test=modal', false);
    const modalBaseFit = await nextFit(0, false);
    await setViewport(modalBaseFit.height);
    await nativeAck(modalBaseFit.id);
    const modalBase = await snapshot();
    const openingOffset = await getBridgeCount();
    await click('scanQr');
    const opening = await nextFit(openingOffset, true, true);
    assert(opening.height > modalBase.viewportHeight + 20, 'QR makes the existing native window taller');
    assert(!(await dialogState('qrDialog', 'qrInterface')).available, 'QR controls must remain hidden during growth');
    await nativeAck(opening.id + 10000);
    for (const fraction of [0.25, 0.7, 1]) {
        await setViewport(Math.round(modalBase.viewportHeight + fraction * (opening.height - modalBase.viewportHeight)));
        assert.deepEqual((await snapshot()).widths, modalBase.widths, 'modal growth must keep the width fixed');
        assert(!(await dialogState('qrDialog', 'qrInterface')).available, 'even the target height must wait for matching ACK');
    }
    await nativeAck(opening.id);
    await until(async () => (await dialogState('qrDialog', 'qrInterface')).available, 'QR controls after the correct ACK');
    assert((await dialogState('qrDialog', 'qrInterface')).fits, 'revealed modal fits the final viewport');
    assert.equal(await evaluate(`document.querySelector('#qrInterface').value`), '192.0.2.1');
    const closingOffset = await getBridgeCount();
    await click('qrClose');
    const closing = await nextFit(closingOffset, true, false);
    assert(closing.height < opening.height - 20, 'QR closing releases the extra native space');
    assert(!(await dialogState('qrDialog', 'qrInterface')).available, 'QR controls cannot remain active during shrink');
    await setViewport(Math.round((opening.height + closing.height) / 2));
    assert.deepEqual((await snapshot()).widths, modalBase.widths, 'modal contraction must keep the width fixed');
    await setViewport(closing.height);
    await nativeAck(closing.id);
    await until(async () => !(await dialogState('qrDialog', 'qrInterface')).open, 'QR dialog fully closed');
    await expectTab('general');

    panelStatus = { phase: 'NET_DOWN', error: '网络连接已改变，正在复核监控状态。' };
    networkName = 'Fixture Wi-Fi 2';
    await until(() => evaluate(`document.querySelector('#problem').textContent.includes('复核')`), 'updated status notice');
    await until(() => evaluate(`document.querySelector('#networkName').textContent==='Fixture Wi-Fi 2'`), 'changed network name', 8000);
    console.log('PASS: immediate browser fallback, bridge ACK ordering, fixed widths, QR modal transition, keyboard scheduler selections, schedule save and live status updates');
    await connection.command('Browser.close').catch(() => {});
}

async function clean() {
    socket?.close();
    if (child?.exitCode === null) {
        child.kill();
        await Promise.race([once(child, 'exit'), sleep(3000)]);
    }
    if (fs.existsSync(profile)) {
        const resolved = fs.realpathSync(profile);
        assert.equal(path.dirname(resolved), profileParent);
        assert(path.basename(resolved).startsWith('sentinel-panel-qa-'));
        fs.rmSync(resolved, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
}

run().finally(clean).catch(error => { console.error(error); process.exitCode = 1; });
