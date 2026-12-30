// Standalone Base — web interface controller


const app = document.querySelector('#app'),
    tabs = document.querySelector('#tabs');

const esc = v => String(v ?? 'Unknown').replace(/[&<>"']/g, c => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
} [c]));

const url = {
    overview: '/overview-information',
    installed: '/installed-applets',
    applets: '/api/applets',
    settings: '/webserver-settings',
    stations: '/api/radio/stations',
    radio: '/api/radio'
};

async function load(u, o) {
    const r = await fetch(u, o),
        j = await r.json().catch(() => ({}));
    if (r.status === 401 && window.showPairing) {
        window.showPairing();
        throw new Error('Browser pairing required')
    }
    if (!r.ok) throw new Error(j.error || 'Request failed (' + r.status + ')');
    return j
}

async function write(u, o = {}) {
    return load(u, o)
}

/** Render the device pairing view. All dynamic text is HTML-escaped. */
function pairingPage(message = '') {
    tabs.hidden = true;
    app.innerHTML = `
        <section class="pairing card">
            <h2>Squeezebox Radio — Web Access</h2>
            <p>Open <strong>Standalone Base → Web Access</strong> on your physical Squeezebox Radio to obtain a pairing code.</p>
            <form id="pair-form">
                <label for="pair-pin">Six-digit pairing code</label>
                <input id="pair-pin" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required placeholder="000 000">
                <label class="remember-browser">
                    <input id="pair-remember" type="checkbox"> Remember this browser
                </label>
                <p class="muted">Keep this browser paired across Radio restarts. Logging out, revoking access or clearing cookies removes the pairing.</p>
                <button>Pair browser</button>
                <div id="pair-message" class="${message ? 'notice error' : ''}">${esc(message)}</div>
            </form>
            <p class="muted">Codes expire after two minutes and can only be used once. Use this interface only on a trusted local network.</p>
        </section>`;

    const form = document.querySelector('#pair-form');
    const pin = document.querySelector('#pair-pin');
    const pairButton = form.querySelector('button');
    const remember = document.querySelector('#pair-remember');

    if (location.protocol === 'https:') {
        const help = document.createElement('p');
        help.textContent = (window.secureTrustHelp ||
                'Verify the full certificate SHA-256 fingerprint against the physical device before entering the pairing code.') +
            ' Then select Secure Web Pairing Code on the device.';
        form.before(help);

        const confirmation = document.createElement('input');
        confirmation.type = 'checkbox';
        confirmation.id = 'certificate-confirmed';
        const label = document.createElement('label');
        label.append(confirmation, document.createTextNode(
            ' I compared every fingerprint group with the physical device.'));
        form.before(label);

        pin.disabled = true;
        pairButton.disabled = true;
        remember.disabled = true;
        confirmation.onchange = () => {
            pin.disabled = !confirmation.checked;
            pairButton.disabled = !confirmation.checked;
            if (confirmation.checked) pin.focus();
        };
    } else {
        pin.focus();
    }

    pin.oninput = () => {
        const digits = pin.value.replace(/\D/g, '').slice(0, 6);
        pin.value = digits.length > 3 ? digits.slice(0, 3) + ' ' + digits.slice(3) : digits;
    };

    form.onsubmit = async event => {
        event.preventDefault();
        if (location.protocol === 'https:' &&
            !document.querySelector('#certificate-confirmed')?.checked) return;

        const code = pin.value.replace(/\D/g, '');
        try {
            const response = await fetch('/api/auth/pair', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    pin: code,
                    remember: remember.checked
                })
            });
            const result = await response.json().catch(() => ({}));
            pin.value = '';
            if (!response.ok) throw new Error(result.error || 'Pairing failed');
            tabs.hidden = false;
            await initAuthenticated();
        } catch (error) {
            const status = document.querySelector('#pair-message');
            status.className = 'notice error';
            status.textContent = error.message;
        }
    };
}

window.showPairing = () => {
    for (const cleanup of [
            window.vpnPageCleanup,
            window.firmwarePageCleanup,
            window.remotePageCleanup,
            window.logsPageCleanup,
            window.performancePageCleanup
        ]) {
        if (cleanup) cleanup();
    }
    pairingPage();
};

function size(b) {
    if (b == null) return 'Unknown';
    const u = ['B', 'KB', 'MB', 'GB'];
    let i = 0,
        n = Number(b);
    while (n >= 1024 && i < 3) {
        n /= 1024;
        i++
    }
    return n.toFixed(i > 1 ? 1 : 0) + ' ' + u[i]
}

function duration(v) {
    let s = Math.floor(Number(v) || 0),
        d = Math.floor(s / 86400);
    s %= 86400;
    return (d ? d + ' days ' : '') + Math.floor(s / 3600) + 'h ' + Math.floor(s % 3600 / 60) + 'm'
}

function facts(a) {
    return '<dl class="facts">' + a.map(x => '<dt>' + esc(x[0]) + '</dt><dd>' + esc(x[1]) + '</dd>').join('') + '</dl>'
}

function card(t, b) {
    return '<section class="card"><h3>' + esc(t) + '</h3>' + b + '</section>'
}

function disk(t, d) {
    if (!d) return card(t, '<p>Not available</p>');
    return card(t, '<div class="big-number">' + esc(size(d.free_bytes)) + ' free</div><div class="meter"><span style="width:' + Number(d.used_percent || 0) + '%"></span></div>' + facts([
        ['Used', size(d.used_bytes) + ' (' + d.used_percent + '%)'],
        ['Total', size(d.total_bytes)],
        ['Mount point', d.path]
    ]))
}

async function overview() {
    const [s, a] = await Promise.all([load(url.overview), load(url.installed)]), active = s.network.interfaces.find(x => x.up && x.name !== 'lo') || s.network.interfaces[0] || {}, m = s.memory, installed = a.filter(x => x.installed);
    app.innerHTML = '<section class="hero"><div><h2>' + esc(s.device.product) + '</h2><div class="address">' + esc(active.ip_address || s.device.hostname) + '</div></div><div class="status">SBWebserver online</div></section><div class="grid">' + card('Device', facts([
        ['Hostname', s.device.hostname],
        ['Firmware', s.device.firmware],
        ['Kernel', s.operating_system.kernel],
        ['Architecture', s.cpu.architecture],
        ['Uptime', duration(s.operating_system.uptime_seconds)]
    ])) + card('Network', facts([
        ['Interface', active.name],
        ['IP address', active.ip_address],
        ['Gateway', s.network.gateway],
        ['DNS', s.network.dns]
    ])) + card('Memory', facts([
        ['Total', size(m.total_kb * 1024)],
        ['Free', size(m.free_kb * 1024)]
    ])) + disk('Persistent storage', s.storage.persistent) + (s.storage.extended ? disk('Extended storage', s.storage.extended) : card('Extended storage', '<p class="muted">Not active</p>')) + card('Installed applets', installed.length ? '<div class="applet-list">' + installed.map(x => '<div class="interface"><strong>' + esc(x.name) + '</strong></div>').join('') + '</div>' : '<p class="muted">No installed applets found.</p>') + '</div>'
}

async function settings() {

    const [s, a] = await Promise.all([load(url.settings), load('/api/auth/status')]);

    app.innerHTML = '<h2>Settings</h2><section class="card"><form id="settings-form"><div class="form-row"><label>Display name</label><input id="name" value="' + esc(s.name) + '"></div><div class="form-row"><label><input id="readonly" type="checkbox" ' + (s.readonly ? 'checked' : '') + '> Read-only mode</label></div><div class="form-row"><label><input id="catalog-sync" type="checkbox" ' + (s.catalogSync ? 'checked' : '') + '> Automatically check GitHub for applet updates</label><small>The release catalog is not signed yet; only enable this on networks you trust.</small></div><button>Save</button><div id="message"></div></form></section><section class="card"><h3>Web Access</h3><p>' + (a.remembered ? 'This browser is remembered until you log out or revoke access.' : 'Browser paired. Session expires ' + esc(new Date(a.expiresAt * 1000).toLocaleString()) + '.') + '</p><button id="auth-logout">Log out this browser</button> <button id="auth-revoke" class="danger">Revoke all web sessions</button></section>';

    document.querySelector('#settings-form').onsubmit = async e => {

        e.preventDefault();

        try {

            await write(url.settings, {
                method: 'PUT',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    port: 80,
                    readonly: document.querySelector('#readonly').checked,
                    catalogSync: document.querySelector('#catalog-sync').checked,
                    name: document.querySelector('#name').value
                })
            });

            document.querySelector('#message').textContent = 'Settings saved.';

        } catch (x) {
            document.querySelector('#message').textContent = x.message;
        }

    };

    document.querySelector('#auth-logout').onclick = async () => {
        await write('/api/auth/logout', {
            method: 'POST'
        });
        pairingPage()
    };

    document.querySelector('#auth-revoke').onclick = async () => {
        if (confirm('Revoke every paired browser session?')) {
            await write('/api/auth/revoke-all', {
                method: 'POST'
            });
            pairingPage()
        }
    };

    if (window.mountBackupControls) window.mountBackupControls(s.readonly);

}

const defs = [
    ['name', 'Internal name'],
    ['title', 'Title'],
    ['version', 'Version'],
    ['target', 'Target'],
    ['min_target_version', 'Minimum target version'],
    ['desc', 'Description'],
    ['changes', 'Changes'],
    ['creator', 'Creator'],
    ['email', 'Email']
];

function fields(x = {}) {
    return defs.map(([k, l]) => '<div class="form-row"><label>' + l + '</label><input name="' + k + '" maxlength="' + (k === 'desc' || k === 'changes' ? 512 : 128) + '" ' + (k === 'name' ? 'pattern="[A-Za-z][A-Za-z0-9_-]*" title="Letters, digits, underscore and hyphen only; no spaces"' : '') + ' value="' + esc(x[k] ?? (k === 'target' ? 'baby' : k === 'min_target_version' ? '7.7' : '')) + '"></div>').join('')
}

function values(f) {
    return Object.fromEntries([...f.querySelectorAll('[name]')].filter(x => x.name !== 'package').map(x => [x.name, x.value.trim()]))
}

async function catalogControls() {

    const heading = app.querySelector('h2');

    if (!heading || heading.textContent !== 'Applet Repository') return;

    const section = document.createElement('section');

    section.className = 'card';

    section.innerHTML = '<h3>GitHub release catalog</h3><p>Merge newer releases without changing local settings or uploaded ZIPs.</p><button id="catalog-refresh">Check for updates</button><p id="catalog-status" role="status"></p>';

    heading.after(section);

    const button = section.querySelector('button'),
        message = section.querySelector('[role=status]');

    try {
        const status = await load('/api/catalog/status');
        if (section.isConnected) message.textContent = status.message
    } catch (error) {
        if (section.isConnected) message.textContent = error.message
    }

    button.onclick = async () => {

        button.disabled = true;

        try {

            await write('/api/catalog/refresh', {
                method: 'POST'
            });

            for (let attempt = 0; attempt < 30; attempt++) {

                if (!section.isConnected) return;

                const status = await load('/api/catalog/status');

                if (!section.isConnected) return;

                message.textContent = status.message;

                if (!status.busy) {
                    if (status.state === 'ok') await applets();
                    return
                }

                await new Promise(resolve => setTimeout(resolve, 1000));

            }

            message.textContent = 'Refresh continues in the background. Reopen this tab to check its result.';

        } catch (error) {
            if (section.isConnected) message.textContent = error.message
        } finally {
            if (section.isConnected) button.disabled = false
        }

    };

}

async function applets() {
    const d = await load(url.applets);
    app.innerHTML = '<h2>Applet Repository</h2><p>Uploading makes a package available to the Logitech Applet Installer; it does not install it.</p>' + (!d.storage_active ? '<div class="notice error">There is not enough writable storage for a local ZIP upload.</div>' : '') + '<section class="card"><h3>Catalog</h3><div class="table-wrap"><table><thead><tr><th>Title</th><th>Name</th><th>Version</th><th>Target</th><th>Source</th><th>SHA-1</th><th>Actions</th></tr></thead><tbody>' + d.applets.map((x, i) => '<tr><td>' + esc(x.title) + '</td><td>' + esc(x.name) + '</td><td>' + esc(x.version) + '</td><td>' + esc(x.target) + '</td><td><span class="badge ' + (x.source === 'local' ? '' : 'off') + '">' + esc(x.source_label || x.source) + (x.conflict ? ' (conflict)' : x.blocked ? ' (shadowed)' : '') + '</span></td><td><code class="digest">' + esc(x.sha) + '</code></td><td><button data-edit="' + i + '">Edit</button> <button class="danger" data-remove="' + i + '">Remove</button>' + (x.source === 'local' ? ' <a class="button" href="' + esc(x.url) + '">ZIP</a>' : '') + '</td></tr>').join('') + '</tbody></table></div></section><section class="card"><h3>Upload applet ZIP</h3><form id="upload-form"><div class="form-row"><label>ZIP package</label><input name="package" type="file" accept=".zip" required></div>' + fields() + '<button ' + (d.storage_active ? '' : 'disabled') + '>Validate and add</button><progress id="progress" max="100" hidden></progress><div id="message"></div></form></section>';

    const f = document.querySelector('#upload-form'),
        msg = document.querySelector('#message'),
        p = document.querySelector('#progress');
    f.package.onchange = () => {
        const m = f.package.files[0]?.name.match(/^([A-Za-z][A-Za-z0-9_-]*)-([A-Za-z0-9._+-]+)\.zip$/i);
        if (m) {
            if (!f.elements.name.value) f.elements.name.value = m[1];
            if (!f.elements.version.value) f.elements.version.value = m[2]
        }
    };
    f.onsubmit = e => {
        e.preventDefault();
        const file = f.package.files[0];
        if (!file) return;
        const fd = new FormData;
        fd.append('package', file, file.name);
        const xhr = new XMLHttpRequest;
        xhr.open('POST', url.applets + '/upload?' + new URLSearchParams(values(f)));
        p.hidden = false;
        xhr.upload.onprogress = e => {
            if (e.lengthComputable) p.value = e.loaded * 100 / e.total
        };
        xhr.onload = () => {
            let j = {};
            try {
                j = JSON.parse(xhr.responseText)
            } catch (e) {}
            if (xhr.status === 401) {
                pairingPage();
                return
            }
            if (xhr.status >= 200 && xhr.status < 300) applets();
            else {
                msg.className = 'notice error';
                msg.textContent = j.error || 'Upload failed'
            }
        };
        xhr.onerror = () => {
            msg.className = 'notice error';
            msg.textContent = 'Upload connection failed'
        };
        xhr.send(fd)
    };

    app.querySelectorAll('[data-edit],[data-remove]').forEach(b => {
        if (d.applets[+(b.dataset.edit ?? b.dataset.remove)].repository_id) b.disabled = true
    });
    app.querySelectorAll('[data-edit]').forEach(b => b.onclick = () => editApplet(d.applets[+b.dataset.edit]));
    app.querySelectorAll('[data-remove]').forEach(b => b.onclick = async () => {
        const x = d.applets[+b.dataset.remove];
        if (confirm('Remove ' + x.title + ' from the catalog? This does not uninstall it.')) {
            await write('/api/applets/' + encodeURIComponent(x.name) + '?delete_package=' + (x.source === 'local' ? 1 : 0), {
                method: 'DELETE'
            });
            applets()
        }
    });
    await catalogControls();
    await mountXmlRepositories()
}

async function editApplet(x) {
    app.innerHTML = '<h2>Edit ' + esc(x.title) + '</h2><section class="card"><form id="edit-form">' + fields(x) + (x.source === 'external' ? '<div class="form-row"><label>External URL</label><input name="url" value="' + esc(x.url) + '"></div><div class="form-row"><label>SHA-1</label><input name="sha" value="' + esc(x.sha) + '"></div>' : '<input type="hidden" name="url" value="' + esc(x.url) + '"><input type="hidden" name="sha" value="' + esc(x.sha) + '">') + '<button>Save metadata</button> <button type="button" id="cancel">Cancel</button><div id="message"></div></form></section>';
    const f = document.querySelector('#edit-form');
    f.elements.name.readOnly = true;
    document.querySelector('#cancel').onclick = applets;
    f.onsubmit = async e => {
        e.preventDefault();
        try {
            await write('/api/applets/' + encodeURIComponent(x.name), {
                method: 'PUT',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(values(f))
            });
            applets()
        } catch (y) {
            document.querySelector('#message').textContent = y.message
        }
    }
}

let radioConfig = null;

const radioHeaders = () => ({
    'Content-Type': 'application/json'
});

function stationForm(x = {}) {
    return '<form id="station-form"><div class="form-row"><label>Type</label><select name="type"><option value="station">Radio station</option><option value="opml" ' + (x.type === 'opml' ? 'selected' : '') + '>Podcast RSS or OPML directory</option><option value="episode">Single MP3 episode</option></select></div><div class="form-row"><label>Name</label><input name="name" maxlength="256" required value="' + esc(x.name || '') + '"></div><div class="form-row"><label>Description</label><input name="description" maxlength="1024" value="' + esc(x.description || '') + '"></div><div class="form-row"><label id="station-url-label">Stream URL</label><textarea name="streamUrl" maxlength="8192" required>' + esc(x.streamUrl || '') + '</textarea></div><div class="form-row"><label>External logo URL</label><textarea name="logoUrl" maxlength="4096">' + esc(x.logoUrl || '') + '</textarea></div><div class="form-row"><label>Local logo</label><div><input name="logo" type="file" accept="image/png,image/jpeg,image/webp"><small>Uploaded artwork takes precedence over the external URL.</small></div></div><div class="form-row" id="station-codec-row"><label>Codec hint</label><select name="codec">' + ['auto', 'mp3', 'aac', 'ogg', 'flac'].map(v => '<option ' + ((x.codec || 'auto') === v ? 'selected' : '') + '>' + v + '</option>').join('') + '</select></div><div class="form-row"><label>Order</label><input name="order" type="number" required value="' + esc(x.order || ((radioConfig?.stations.length || 0) + 1) * 10) + '"></div><div class="form-row"><label><input name="enabled" type="checkbox" ' + (x.enabled === false ? '' : 'checked') + '> Enabled</label></div><input name="logoFile" type="hidden" value="' + esc(x.logoFile || '') + '"><button>Save</button> <button type="button" id="station-cancel">Cancel</button><div id="station-message"></div></form>'
}

async function uploadStationLogo(file) {
    if (!file) return '';
    const fd = new FormData;
    fd.append('logo', file, file.name);
    const r = await fetch(url.radio + '/logos', {
            method: 'POST',
            body: fd
        }),
        j = await r.json().catch(() => ({}));
    if (r.status === 401) {
        pairingPage();
        throw new Error('Browser pairing required')
    }
    if (!r.ok) throw new Error(j.error || 'Logo upload failed');
    return j.logoFile
}

function editStation(x, podcast = false) {
    app.innerHTML = '<h2>' + (x ? 'Edit' : 'Add') + ' Station</h2><section class="card">' + stationForm(x) + '</section>';
    const f = document.querySelector('#station-form');
    document.querySelector('#station-cancel').onclick = stations;
    if (x?.description === '[Podcast MP3]' && x.type === 'station') {
        f.elements.type.value = 'episode';
    }
    const updateType = () => {
        const directory = f.elements.type.value === 'opml';
        const episode = f.elements.type.value === 'episode';
        f.description.closest('.form-row').hidden = episode;
        if (!episode && f.description.value === '[Podcast MP3]') f.description.value = '';
        f.streamUrl.placeholder = episode ? 'Direct MP3 link' : directory ? 'RSS feed or OPML link' : 'Stream link';
        document.querySelector('#station-url-label').textContent = directory ? 'Podcast RSS or OPML URL' : episode ? 'Episode MP3 URL' : 'Stream URL';
        document.querySelector('#station-codec-row').hidden = directory || episode;
    };
    if (podcast) {
        f.elements.type.value = 'opml';
        f.streamUrl.placeholder = 'Paste the RSS feed link, then save and open Podcasts on the Radio';
        f.streamUrl.inputMode = 'url';
        f.streamUrl.focus();
    }
    f.elements.type.onchange = updateType;
    updateType();
    f.onsubmit = async e => {
        e.preventDefault();
        const msg = document.querySelector('#station-message');
        try {
            const logo = await uploadStationLogo(f.logo.files[0]);
            const body = {
                expectedRevision: radioConfig.revision,
                type: f.elements.type.value === 'episode' ? 'station' : f.elements.type.value,
                name: f.name.value,
                description: f.elements.type.value === 'episode' ? '[Podcast MP3]' : f.description.value,
                streamUrl: f.streamUrl.value,
                logoUrl: f.logoUrl.value,
                logoFile: logo || f.logoFile.value,
                codec: f.elements.type.value === 'opml' ? 'auto' : f.elements.type.value === 'episode' ? 'mp3' : f.codec.value,
                enabled: f.enabled.checked,
                order: Number(f.order.value)
            };
            await write(x ? url.stations + '/' + encodeURIComponent(x.id) : url.stations, {
                method: x ? 'PUT' : 'POST',
                headers: radioHeaders(),
                body: JSON.stringify(body)
            });
            stations()
        } catch (y) {
            msg.className = 'notice error';
            msg.textContent = y.message
        }
    }
}

async function reorderStation(i, d) {
    const ids = radioConfig.stations.map(x => x.id),
        j = i + d;
    if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    await write(url.stations + '/reorder', {
        method: 'POST',
        headers: radioHeaders(),
        body: JSON.stringify({
            expectedRevision: radioConfig.revision,
            ids
        })
    });
    stations()
}

function parseCsv(text) {
    const rows = [];
    let row = [],
        v = '',
        q = false;
    for (let i = 0; i <= text.length; i++) {
        const c = text[i] || '\n';
        if (q) {
            if (c === '"' && text[i + 1] === '"') {
                v += '"';
                i++
            } else if (c === '"') q = false;
            else v += c
        } else if (c === '"') q = true;
        else if (c === ',') {
            row.push(v);
            v = ''
        } else if (c === '\n') {
            row.push(v.replace(/\r$/, ''));
            if (row.some(Boolean)) rows.push(row);
            row = [];
            v = ''
        } else v += c
    }
    const h = rows.shift() || [],
        need = ['id', 'name', 'description', 'streamUrl', 'logoUrl', 'logoFile', 'codec', 'enabled', 'order'];
    if (!need.every(x => h.includes(x))) throw new Error('CSV header is not supported');
    return rows.map(r => Object.fromEntries(h.map((k, i) => [k, k === 'enabled' ? String(r[i]).toLowerCase() === 'true' : k === 'order' ? Number(r[i]) : r[i] || ''])))
}

async function importStations(file, mode) {
    const text = await file.text();
    let cfg = file.name.toLowerCase().endsWith('.csv') ? {
        schemaVersion: 1,
        revision: 0,
        stations: parseCsv(text)
    } : JSON.parse(text);
    if (!Array.isArray(cfg.stations)) throw new Error('Import does not contain a stations array');
    const used = new Set([...radioConfig.stations, ...cfg.stations].map(x => x.id).filter(Boolean));
    cfg.stations.forEach((x, i) => {
        if (!x.id) {
            let base = (x.name || 'station').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'station',
                id = base,
                n = 2;
            while (used.has(id)) id = base + '-' + n++;
            x.id = id;
            used.add(id)
        }
        if (!x.order) x.order = (i + 1) * 10;
        if (!x.codec) x.codec = 'auto'
    });
    if (!confirm('Import preview: ' + cfg.stations.length + ' station(s), mode ' + mode + '. Continue?')) return;
    await write(url.radio + '/import', {
        method: 'POST',
        headers: radioHeaders(),
        body: JSON.stringify({
            expectedRevision: radioConfig.revision,
            mode,
            config: cfg
        })
    });
    stations()
}

// Episode sharing uses only catalog metadata and public publisher enclosures.
function podcastLink(text) {
    const raw = String(text).match(/https:\/\/[^\s<>"']+/i)?.[0];
    if (!raw) throw Error('Paste an Apple Podcasts or Spotify episode link.');
    const u = new URL(raw.replace(/[),.!]+$/, ''));
    if (u.username || u.password || u.port) throw Error('Invalid episode link.');
    if (u.hostname === 'podcasts.apple.com') {
        const m = u.pathname.match(/^\/(?:([a-z]{2})\/)?podcast\/(?:[^/]+\/)?id(\d+)\/?$/i);
        const id = u.searchParams.get('i');
        if (m && /^\d+$/.test(id || '')) return {show:m[2], id, country:m[1] || 'us'};
    }
    const m = u.pathname.match(/^\/(?:intl-[a-z-]+\/)?episode\/([A-Za-z0-9]{22})\/?$/);
    if (u.hostname === 'open.spotify.com' && m) return {spotify:m[1]};
    throw Error('Use an episode link, not a show, track or shortened URL.');
}

async function catalog(endpoint, params) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 18000);
    try {
        const response = await fetch(endpoint + '?' + new URLSearchParams(params),
            {signal:controller.signal, credentials:'omit', referrerPolicy:'no-referrer'});
        if (!response.ok) throw Error('Catalog unavailable (' + response.status + '). Try again later.');
        return await response.json();
    } finally { clearTimeout(timer); }
}

function playableEpisode(e) {
    try {
        const u = new URL(e.episodeUrl);
        return !!e.trackName && /^https?:$/.test(u.protocol) && !u.username && !u.password &&
            (!u.port || (typeof vinLAN === 'function' && vinLAN(e.episodeUrl))) && e.episodeUrl.length <= 8192 &&
            (e.episodeFileExtension?.toLowerCase() === 'mp3' || (!e.episodeFileExtension && /\.mp3$/i.test(u.pathname)));
    } catch { return false; }
}

async function resolveEpisode(input) {
    let term = input.trim(), fromSpotify = false;
    if (!term) throw Error('Paste an episode link or enter its title.');
    if (/https?:\/\//i.test(term)) {
        const link = podcastLink(term);
        if (link.show) {
            const data = await catalog('https://itunes.apple.com/lookup',
                {id:link.show, country:link.country, entity:'podcastEpisode', limit:200});
            const episode = data.results.find(e => String(e.trackId) === link.id);
            if (!episode) throw Error('Episode missing from the latest 200. Search by episode title instead.');
            if (!playableEpisode(episode)) throw Error('No public MP3 for this episode.');
            return [episode];
        }
        const info = await catalog('https://open.spotify.com/oembed',
            {url:'https://open.spotify.com/episode/' + link.spotify});
        term = info.title;
        fromSpotify = true;
        if (!term) throw Error('Spotify title unavailable. Search by title instead.');
    }
    const data = await catalog('https://itunes.apple.com/search',
        {entity:'podcastEpisode', term:term.slice(0,220), limit:50});
    const normalize = s => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu,' ').trim();
    const key = normalize(term);
    const matches = data.results.filter(playableEpisode);
    const exact = matches.filter(e => normalize(e.trackName) === key);
    return (fromSpotify || exact.length ? exact : matches).slice(0,10);
}

async function sendEpisode(e) {
    if (!playableEpisode(e)) throw Error('Missing public MP3.');
    const token = Array.from(crypto.getRandomValues(new Uint8Array(6)), n => n.toString(16).padStart(2,'0')).join('');
    const post = (path, body, method='POST') => write(path, {
        method, headers:radioHeaders(), body:JSON.stringify(body)
    });
    const cfg = await write(url.stations);
    const old = cfg.stations.find(s => s.type === 'station' && /^\[Cast:\d+:[a-f0-9]{12}\]$/.test(s.description));
    const name = Array.from(e.trackName).slice(0,64).join('');
    await post(url.stations + (old ? '/' + encodeURIComponent(old.id) : ''), {
        expectedRevision:cfg.revision, name, type:'station', codec:'mp3', enabled:true,
        description:'[Cast:' + Math.floor(Date.now()/1000) + ':' + token + ']', streamUrl:e.episodeUrl, order:old?.order || 10,
        logoFile:'', logoUrl:''
    },old ? 'PUT' : 'POST');

}

function shareEpisodePage() {
    const raw = location.hash.slice('#episode='.length);
    const shared = /^https:\/\//i.test(raw) ? raw : new URLSearchParams(location.hash.slice(1)).get('episode') || '';
    history.replaceState(null,'','/');
    app.innerHTML = '<section class="card"><h2>Play a podcast episode</h2>' +
        '<form id="episode-search"><label>Apple Podcasts or Spotify episode link, or episode title' +
        '<textarea required maxlength="4096" name="link" rows="3"></textarea></label>' +
        '<p>Look up public MP3s with Apple. Spotify links use Spotify for the title. Check the show and date before playing.</p>' +
        '<button>Find episode</button></form><p role="status"></p><div id="matches"></div></section>';
    const form = app.querySelector('form'), status = app.querySelector('[role=status]'), list = app.querySelector('#matches');
    form.elements.link.value = shared.slice(0,4096);
    form.onsubmit = async event => {
        event.preventDefault();
        const submit = form.querySelector('button');
        submit.disabled = true;
        list.replaceChildren();
        status.textContent = 'Looking up episode…';
        try {
            const matches = await resolveEpisode(form.elements.link.value);
            status.textContent = matches.length ? 'Choose a public episode. Playing replaces the last shared slot.' :
                'No public MP3 found. Try a shorter title. Exclusive or subscription episodes may be unavailable.';
            for (const e of matches) {
                const row = document.createElement('p'), button = document.createElement('button');
                button.textContent = 'Play on Radio';
                row.textContent = [e.trackName,e.collectionName,e.releaseDate?.slice(0,10)].filter(Boolean).join(' · ') + ' ';
                row.append(button);
                list.append(row);
                button.onclick = async () => {
                    submit.disabled = true;
                    list.querySelectorAll('button').forEach(b => b.disabled=true);
                    status.textContent = 'Sending…';
                    try {
                        await sendEpisode(e);
                        status.textContent = 'Sent. Enable phone sharing in Podcasts for automatic playback, or select the episode there.';
                    } catch (err) { status.textContent = err.message; }
                    finally {
                        submit.disabled = false;
                        list.querySelectorAll('button').forEach(b => b.disabled=false);
                    }
                };
            }
        } catch (err) { status.textContent = err.message + ' You can also search by title.'; }
        finally { submit.disabled = false; }
    };
    // Only resolve recognized share URLs. Never start playback from navigation.
    if (shared) {
        try { podcastLink(shared); form.requestSubmit(); }
        catch { status.textContent = 'Check the episode link and tap Find episode.'; }
    }
}

// Date-only catalog. The listener's LAN media library supplies every recording.
const vinDates = '2017-11-05 2015-07-04 2015-05-02 2015-04-30 2015-04-29 2015-04-25 2015-04-23 2015-04-22 2015-04-18-pledges-only 2015-04-18-no-pledges 2015-04-18-full 2015-04-16 2015-04-15 2015-04-11 2015-04-09 2015-04-08 2015-04-04 2015-04-02 2015-04-01 2015-03-28 2015-03-26 2015-03-25 2015-03-21 2015-03-19 2015-03-18 2015-03-14 2015-03-12 2015-03-11 2015-03-07 2015-03-05 2015-03-04 2015-02-28 2015-02-26 2015-02-25 2015-02-21 2015-02-19 2015-02-18 2015-02-14 2015-02-12 2015-02-11 2015-02-07 2015-02-05 2015-02-04 2015-01-31 2015-01-29 2015-01-28 2015-01-24 2015-01-22 2015-01-21 2015-01-17 2015-01-15 2015-01-14 2015-01-10 2015-01-08 2015-01-07 2015-01-03 2015-01-01 2014-12-31 2014-12-27 2014-12-25 2014-12-24 2014-12-20 2014-12-17 2014-12-13 2014-12-11 2014-12-10 2014-12-06 2014-12-04 2014-12-03 2014-11-29 2014-11-27 2014-11-26 2014-11-22 2014-11-20 2014-11-19 2014-11-15 2014-11-13 2014-11-12 2014-11-08 2014-11-06 2014-11-05 2014-11-01 2014-10-30 2014-10-29 2014-10-25 2014-10-23 2014-10-22 2014-10-18 2014-10-16 2014-10-15 2014-10-11 2014-10-09 2014-10-08 2014-10-04 2014-10-02 2014-10-01 2014-09-27 2014-09-25 2014-09-24 2014-09-20 2014-09-18 2014-09-17 2014-09-13 2014-09-11 2014-09-10 2014-09-06 2014-09-04 2014-09-03 2014-08-30 2014-08-28 2014-08-27 2014-08-23 2014-08-21 2014-08-20 2014-08-16 2014-08-14 2014-08-13 2014-08-09 2014-08-07 2014-08-06 2014-08-02 2014-07-30 2014-07-26 2014-07-24 2014-07-23 2014-07-19 2014-07-17 2014-07-16 2014-06-21 2014-06-19 2014-06-18 2014-06-14 2014-06-12 2014-06-11 2014-06-07 2014-06-05 2014-06-04 2014-05-31 2014-05-29 2014-05-28 2014-05-24 2014-05-22 2014-05-21 2014-05-17 2014-05-15 2014-05-14 2014-05-10 2014-05-08 2014-05-07 2014-05-03 2014-05-01 2012-04-12 2012-04-11 2011-12-10 2011-12-08 2011-12-07 2011-12-03 2011-12-01 2011-11-30 2011-11-26 2011-11-24 2011-11-23 2011-11-19 2011-11-17 2011-11-16 2011-11-12 2011-11-10 2011-11-09 2011-11-05 2011-10-29 2011-10-27 2011-10-26 2011-10-22 2011-10-20 2011-10-19 2011-10-15 2011-10-13 2011-10-12 2011-10-08 2011-10-06 2011-10-05 2011-10-01 2011-09-29 2011-09-28 2011-09-24 2010-06-26 2010-06-19 2010-06-05 2010-05-01 2009-04-04 2007-11-10 2007-05-27 2007-05-26 2007-05-20 2007-05-19 2007-05-13 2007-05-12 2007-05-06 2007-05-05 2007-01-06 2006-12-09 2006-06-25 2006-06-24 2006-06-18 2006-06-17 2006-06-10 2006-06-03 2004-10-30 2004-01-31 2003-09-20 2003-03-29 2003-03-15 2002-12-07 2002-11-23 2002-09-21 2002-09-14 2002-08-10 2002-08-03 2002-07-27 2002-07-13 2002-06-29 2002-06-22 2001-09-29 2001-07-28-part2 2001-07-28-part1 2001-07-14 2001-07-07 2001-06-30 2001-06-16 2001-05-26 2001-05-05 2001-04-21 2001-04-14 2001-03-29 2001-03-28 2001-03-01 2001-02-14 2001-02-13 2001-02-08 2001-02-07 2001-02-06 2001-02-01 2001-01-31 2001-01-30 2001-01-25 2001-01-24 2001-01-23 2001-01-18 2001-01-17 2001-01-16 2001-01-11 2001-01-10 2001-01-09 2001-01-04 2001-01-03 2001-01-02 2000-12-31 2000-12-24 2000-09-07 2000-09-06 2000-09-05 2000-07-18 2000-07-13 2000-06-07 2000-05-24 2000-05-23 2000-05-17 2000-05-04 2000-01-27 1999-11-06 1998-09-27 1998-06-28 1998-04-19 1997-12-14 1997-12-12 1997-12-07 1997-09-21 1997-08-17 1997-04-06 1997-02-23 1997-01-05 1996-12-22 1996-11-10 1996-11-03 1996-08-25 1996-08-18 1996-06-06-part2 1996-06-06-part1 1996-04-14 1995-11-19 1993-06-13 1993-02-19 1992-01-20 1989-11-26 1988-10-30 1986-03-31 1976-04-18'.split(' ');
function vinLAN(value) {
    try {
        const u = new URL(value);
        const [a,b] = u.hostname.split('.').map(Number);
        return /^http:\/\/\d+\.\d+\.\d+\.\d+(:\d+)?\//.test(value) &&
            !u.username && !u.password && !u.search && !u.hash && u.port !== '0' &&
            !/[\\\s?#@]/.test(value) && u.hostname === value.split('/')[2].split(':')[0] &&
            (a===10 || (a===192 && b===168) || (a===172 && b>=16 && b<=31));
    } catch { return false; }
}
function vinFile(cfg,id) {
    if (!vinDates.includes(id)) return '';
    const rows = cfg.stations.filter(s=>s.enabled && vinLAN(s.streamUrl));
    const single = rows.find(s=>s.description==='[Podcast MP3]' &&
        s.streamUrl.toLowerCase().endsWith('/'+id+'.mp3'));
    const library = rows.find(s=>s.description==='[VINdication library]' && s.streamUrl.endsWith('/'));
    return single?.streamUrl || (library ? library.streamUrl+id+'.mp3' : '');
}
let vinTransfer;
const vinPhoneFiles = () => new Promise((resolve,reject)=>{
    const request=indexedDB.open('vin-recordings',1);
    request.onupgradeneeded=()=>request.result.createObjectStore('files');
    request.onsuccess=()=>resolve(request.result);
    request.onerror=()=>reject(request.error);
});
async function vinStored(mode,operation){
    const db=await vinPhoneFiles();
    try{
        return await new Promise((resolve,reject)=>{
            const tx=db.transaction('files',mode);
            const request=operation(tx.objectStore('files'));
            tx.oncomplete=()=>resolve(request.result);
            tx.onabort=tx.onerror=()=>reject(tx.error||request.error);
        });
    }finally{db.close()}
}
async function vinPlayFile(file,id,status){
    if(!file.size||file.size>2147483648)throw Error('Choose an MP3 smaller than 2 GB.');
    const token=Array.from(crypto.getRandomValues(new Uint8Array(16)),v=>v.toString(16).padStart(2,'0')).join('');
    const relay='http://'+location.hostname+':18924';
    const stream=relay+'/r/'+token+'/'+file.size+'.mp3';
    if(location.protocol!=='http:'||!vinLAN(stream))throw Error('Open the paired Radio page using its local HTTP address.');
    await sendEpisode({episodeUrl:stream,trackName:'VINdication '+id,episodeFileExtension:'mp3'});
    vinTransfer=token;
    let position=0,lastProgress=Date.now(),waiting=true;
    const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
    status.textContent='Waiting for the Radio. Keep this page open.';
    while(vinTransfer===token && position<file.size){
        if(Date.now()-lastProgress>90000)throw Error('The Radio stopped requesting audio. Enable phone sharing on the Radio, then tap Play again.');
        if(waiting){
            const state=await fetch(relay+'/q/'+token+'/position',{cache:'no-store',credentials:'omit'});
            if(state.status===404){await pause(500);continue}
            if(!state.ok)throw Error('Could not contact the Radio.');
            position=Number(await state.text());
            waiting=false;
        }
        const end=Math.min(position+65536,file.size);
        const response=await fetch(relay+'/w/'+token+'/'+position,{method:'POST',credentials:'omit',body:file.slice(position,end,'text/plain')});
        if(response.status===404){waiting=true;await pause(500);continue}
        if(!response.ok && response.status!==409)throw Error('Transfer interrupted. Tap Play to retry.');
        const next=Number(await response.text());
        if(!Number.isSafeInteger(next)||next<0||next>file.size)throw Error('Unexpected playback position.');
        if(next===position){await pause(250);continue}
        position=next;lastProgress=Date.now();
        status.textContent='Sending '+id+' · '+Math.floor(100*position/file.size)+'% · Keep this page open.';
    }
    if(vinTransfer===token)status.textContent='Recording sent to the Radio.';
}

function vinPage() {
    const old=radioConfig.stations.find(s=>s.description==='[VINdication library]');
    const years=[...new Set(vinDates.map(id=>id.slice(0,4)))];
    app.innerHTML='<section class="card"><h2>VINdication</h2><p>Vin Scelsa · '+vinDates.length+' listings across '+years.length+' years</p>'+
        '<p>Tap Play and choose your MP3 the first time. Keep this page open while the Radio plays.</p><details><summary>Existing network library</summary><form id="vin-library"><label>My MP3 library on the local network<input required type="url" name="folder" placeholder="http://192.168.1.20:8000/Vin/"></label>'+
        '<p>Use a private IPv4 address and a folder containing your recordings. Use the filenames shown below. This catalog contains dates only.</p>'+
        '<button>Save library</button> <button type="button" id="vin-back">Back to stations</button></form></details>'+
        '<p><label>Broadcast year <select id="vin-year">'+years.map(y=>'<option>'+y+'</option>').join('')+'</select></label></p>'+
        '<p role="status"></p><div id="vin-shows"></div></section>';
    const form=app.querySelector('form'), year=app.querySelector('#vin-year');
    const status=app.querySelector('[role=status]'),list=app.querySelector('#vin-shows');
    form.elements.folder.value=old?.streamUrl || '';
    app.querySelector('#vin-back').onclick=stations;
    const remembered=new Set();
    vinStored('readonly',store=>store.getAllKeys()).then(keys=>keys.forEach(key=>remembered.add(key))).catch(()=>{});
    const render=()=>{
        list.replaceChildren();
        for (const id of vinDates.filter(x=>x.startsWith(year.value+'-'))) {
            const row=document.createElement('p'), button=document.createElement('button');
            const media=vinFile(radioConfig,id);
            row.textContent=(id==='2014-07-30'?'July 30–31 · ':'')+id+'.mp3 ';
            button.textContent='Play on Radio';
            button.disabled=false;
            const picker=document.createElement('input');
            picker.type='file';picker.accept='.mp3,audio/mpeg';picker.hidden=true;
            picker.onchange=async()=>{
                const file=picker.files[0];if(!file)return;
                try{
                    try{await vinStored('readwrite',store=>store.put(file,id));remembered.add(id)}catch{}
                    await vinPlayFile(file,id,status);
                }catch(e){status.textContent=e.message}
                picker.value='';
            };
            row.append(picker);
            button.onclick=async()=>{
                button.disabled=true;
                try {
                    if(remembered.has(id)){
                        const file=await vinStored('readonly',store=>store.get(id));
                        if(file){await vinPlayFile(file,id,status);return;}
                        remembered.delete(id);
                    }
                    if(!media){picker.click();return;}
                    await sendEpisode({episodeUrl:media,trackName:'VINdication '+id,episodeFileExtension:'mp3'});
                    status.textContent='Sent '+id+'. Enable phone sharing in Podcasts for automatic playback.';
                } catch(e) {status.textContent=e.message;}
                finally {button.disabled=false;}
            };
            row.append(button);
            list.append(row);
        }
    };
    year.onchange=render;
    form.onsubmit=async e=>{
        e.preventDefault();
        let folder=form.elements.folder.value.trim();
        if(!folder.endsWith('/')) folder+='/';
        if (!vinLAN(folder)) {status.textContent='Use an HTTP folder on a private IPv4 address, without a query or login.';return;}
        try {
            const cfg=await write(url.stations);
            const current=cfg.stations.find(s=>s.description==='[VINdication library]');
            await write(url.stations+(current?'/'+encodeURIComponent(current.id):''),{
                method:current?'PUT':'POST',headers:radioHeaders(),
                body:JSON.stringify({type:'station',name:'VINdication',description:'[VINdication library]',
                    codec:'mp3',streamUrl:folder,logoUrl:'',logoFile:'',order:current?.order||10,
                    enabled:true,expectedRevision:cfg.revision})
            });
            radioConfig=await write(url.stations);
            status.textContent='Library saved. Reopen the year on your Radio.';
            render();
        } catch(err) {status.textContent=err.message;}
    };
    render();
}

const podcastShelves = [{"title": "Sound Opinions", "url": "https://feeds.simplecast.com/Nn6fjnB0", "cover": "pod-d6b560b7b9a357", "image": "https://image.simplecastcdn.com/images/2cf6a02f-0d83-47c7-a772-7eb4e1c50adb/d182c7bb-4d58-486e-a96c-aa81c821150b/3000x3000/a68a13e373ec132f337c6262692a9e70592305965f2778c37bdd164c3e1906b4c4e9d0e23dd8b799a022c5079924ea399a2dd748b2eebeddf2f8d783ffaca98a.jpeg?aid=rss_feed"}, {"title": "The Proteomics Show", "url": "https://anchor.fm/s/ce210650/podcast/rss", "cover": "pod-7af5636e7fc107", "image": "https://d3t3ozftmdmh3i.cloudfront.net/production/podcast_uploaded_nologo/34482708/34482708-1668797192978-8ca4407d29cd6.jpg"}];

// Public show snapshots are also usable when a feed host blocks cross-origin requests.
async function podcastShelf(preferredFeed) {
    const cfg = await load(url.stations);
    const shows=cfg.stations.filter(row=>row.enabled && (row.type==='opml' || podcastShelves.some(s=>s.url===row.streamUrl))).map(row=>({
        ...podcastShelves.find(s=>s.url===row.streamUrl),title:row.name||podcastShelves.find(s=>s.url===row.streamUrl)?.title,
        url:row.streamUrl,id:row.id
    }));
    const client = 'podcast_'+Array.from(crypto.getRandomValues(new Uint8Array(10)), b=>b.toString(16).padStart(2,'0')).join('');
    let sequence=0, busy=false;
    const artwork = (id, fallback) => {
        const img = document.createElement('img');
        img.alt=''; img.loading='lazy'; img.referrerPolicy='no-referrer';
        if(id) img.src='/podart/'+id+'-200.jpg'; else if(/^https:/.test(fallback)) img.src=fallback; else img.hidden=true;
        img.onerror=()=>{img.onerror=null; if(/^https:/.test(fallback)) img.src=fallback; else img.hidden=true;};
        return img;
    };
    app.innerHTML=`<section id="pod-library">
    <style>
    #pod-library{max-width:760px;margin:auto;--ink:#142e36;--accent:#006755;color:var(--ink);background:#f8f8f3;border-radius:18px;padding:clamp(12px,3vw,24px)}
    #pod-library button{cursor:pointer;min-height:44px;white-space:normal;line-height:1.3;font:inherit}
    #pod-library .shelf{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
    #pod-library .shelf button{border:2px solid transparent;text-align:left;background:white;color:var(--ink);padding:7px;border-radius:14px;font-weight:650}
    #pod-library .shelf button[aria-pressed=true]{border-color:var(--accent);background:#e1f2ec}
    #pod-library img{aspect-ratio:1;object-fit:cover;border-radius:9px}
    #pod-library .shelf img{display:block;width:100%;margin-bottom:8px}
    #pod-library .episode{display:grid;grid-template-columns:54px 1fr 46px;align-items:center;width:100%;gap:12px;padding:12px 0;background:transparent;border:none;border-top:1px solid #d4ded9;border-radius:0;text-align:left;color:var(--ink)}
    #pod-library .episode img{width:54px}
    #pod-library .episode small{display:block;color:#466065;margin-top:4px}
    #pod-library .episode b{border-radius:50%;background:var(--accent);color:white;text-align:center;line-height:42px;width:42px}
    #pod-library .keys{display:flex;gap:6px;flex-wrap:wrap;position:sticky;top:0;z-index:2;background:#f8f8f3;padding:10px 0}
    #pod-library .keys button{flex:auto;background:var(--ink);color:white;padding:6px;border-radius:10px}
    #pod-library h2,#pod-library h3{color:var(--ink);margin:12px 0}
    #pod-library p{font-size:14px;color:#365258}
    #pod-library a{color:var(--accent);font-weight:bold}
    </style>
    <h2>Podcasts</h2><button class="open-vin">VINdication recordings</button><details><summary>Add podcast</summary>
    <form class="feed-form"><p><label>Show name <input name="showName" required maxlength="256"></label></p>
    <p><label>Podcast RSS feed URL <input name="feed" type="url" required maxlength="8192" placeholder="https://"></label></p>
    <button type="submit">Save podcast</button><p class="feed-message" role="alert"></p></form></details>
    <div class="shelf"></div><div class="subscriptions"></div>
    <section class="deck">
    <style>
    #pod-library .deck{margin:14px 0;padding:16px;background:#102f35;color:#f6f6eb;border-radius:20px;box-sizing:border-box}
    #pod-library .deck.big{position:fixed;inset:0;margin:0;z-index:9999;border-radius:0;overflow:auto;padding:max(18px,env(safe-area-inset-top)) 20px max(18px,env(safe-area-inset-bottom));background:linear-gradient(#1f5053,#0c252e)}
    #pod-library .deck>div,#pod-library .deck>p{max-width:460px;margin:auto}
    #pod-library .deck .keys{display:grid;grid-template-columns:1fr 1fr;gap:9px;background:none;position:static;padding:14px 0}
    #pod-library .deck button{background:#285058;color:white;font-weight:600;border:0;border-radius:14px;touch-action:manipulation;padding:10px}
    #pod-library .deck button:disabled{opacity:.45}
    #pod-library .deck button:active{background:#437277}
    #pod-library .deck .primary{background:#9cead3;color:#103339}
    #pod-library .big .keys button{min-height:clamp(52px,8dvh,76px);font-size:21px}
    #pod-library .deck p{color:#b6ddd6;min-height:22px;text-align:center}
    #pod-library .deck img{width:76px}
    #pod-library .deck.big img{width:min(58vw,29dvh,260px);box-shadow:0 12px 30px #0016}
    #pod-library .big .display>div{flex-direction:column;text-align:center}
    #pod-library .big .display small+div{font-size:clamp(21px,3dvh,28px)!important;line-height:1.18}
    #pod-library .display small{color:#9cead3}
    #pod-library .display span{font-variant-numeric:tabular-nums;font-size:18px}
    </style>
    <div style="display:flex;justify-content:space-between;align-items:center"><strong>Squeezebox</strong><button class="expand">Full player ↗</button></div>
    <div class="keys"><button class="primary" data-key="play">Play</button><button class="primary" data-key="pause">Pause</button>
    <button data-key="play" data-skip="15" disabled>+15 s</button><button data-key="encoder_press" data-skip="30" disabled>+30 s</button>
    <button data-key="volume_down" aria-label="Volume down">Vol −</button><button data-key="volume_up" aria-label="Volume up">Vol +</button></div>
    <p role="status"></p></section>
    <a href="/remote">Live Radio screen &amp; controls →</a>
    <p>On the Radio, choose Podcasts → Enable phone sharing once. Tap an episode to send it.</p>
    <h3></h3><div class="episodes"></div></section>`;
    const root=app.querySelector('#pod-library'), notice=root.querySelector('[role=status]');

    root.querySelector('.open-vin').onclick=()=>{history.replaceState(null,'','#vin');show('vin')};
    const feedForm=root.querySelector('.feed-form');
    feedForm.onsubmit=async event=>{
        event.preventDefault();
        const button=feedForm.querySelector('button'), message=feedForm.querySelector('.feed-message');
        if(button.disabled)return;
        button.disabled=true;
        try{
            const feed=new URL(feedForm.elements.feed.value.trim());
            if(!['https:','http:'].includes(feed.protocol))throw Error('Enter an HTTP or HTTPS feed URL.');
            const name=feedForm.elements.showName.value.trim();
            if(!name)throw Error('Enter a show name.');
            const latest=await load(url.stations,{cache:'no-store'});
            if(latest.stations.some(row=>row.streamUrl===feed.href))throw Error('This feed already exists. You can manage it under Standalone Radio.');
            const row={type:'opml',name,description:'',streamUrl:feed.href,logoUrl:'',logoFile:'',codec:'auto',enabled:true,order:(latest.stations.length+1)*10};
            await write(url.stations,{method:'POST',headers:radioHeaders(),body:JSON.stringify({...row,expectedRevision:latest.revision})});
            await podcastShelf(feed.href);
            return;
        }catch(error){message.textContent=error.message}
        finally{button.disabled=false}
    };
    const panel=document.createElement('div');
    panel.className='display';
    root.querySelector('.keys').before(panel);
    const deck=root.querySelector('.deck'), expand=deck.querySelector('.expand');
    function enlarge(big){
        deck.classList.toggle('big',big);
        expand.textContent=big?'↓ Library':'Full player ↗';
        expand.setAttribute('aria-expanded',String(big));
    }
    enlarge(location.hash==='#player');
    expand.onclick=()=>{enlarge(!deck.classList.contains('big'));history.replaceState(null,'',deck.classList.contains('big')?'#player':'#podcasts')};
    const stamp=ms=>Math.floor(ms/60000)+':'+String(Math.floor(ms/1000)%60).padStart(2,'0');
    let current, last;
    function paint() {
        deck.querySelectorAll('[data-skip]').forEach(b=>b.disabled=!current?.seekable || !['PAUSED','PLAYING','SAVED'].includes(current.state));
        deck.querySelector('.primary').textContent=current?.state==='SAVED'?'Resume':'Play';
        if(!current || !current.title || current.state==='STOPPED'){panel.textContent='Choose an episode in the library.';last=null;return;}
        const elapsed=current.state==='PLAYING'?Math.max(0,Math.min(90000,Date.now()-current.stamp*1000)):0;
        const pos=Math.min(current.duration||Infinity,Math.max(0,current.position+elapsed));
        const key=JSON.stringify([current.title,current.state,current.cover]);
        if(last!==key){
            last=key;
            panel.innerHTML='<div style="display:flex;align-items:center;gap:14px;margin-top:18px"><div><small></small><div style="font-size:17px;font-weight:bold;margin:5px 0"></div><span></span></div></div><progress style="width:100%;accent-color:#9cead3;height:10px"></progress>';
            const art=artwork(current.cover);
            art.loading='eager';
            panel.firstChild.prepend(art);
            panel.querySelector('small').textContent=current.state+' · '+(current.show||'Podcast');
            panel.querySelector('small + div').textContent=current.title;
        }
        panel.querySelector('span').textContent=stamp(pos)+(current.duration?' / '+stamp(current.duration):'');
        const bar=panel.querySelector('progress');
        bar.max=current.duration||1;bar.value=pos;bar.hidden=!current.duration;
    }
    async function poll(){
        if(!root.isConnected)return;
        if(!document.hidden){
            try{
                const data=await load('/api/podcasts/now.json',{cache:'no-store'});
                current=data.state==='PLAYING' && Date.now()-data.stamp*1000>100000?null:data;
                paint();
            }catch{current=null;paint();}
        }
        if(root.isConnected)setTimeout(poll,4000);
    }
    const ticker=setInterval(()=>root.isConnected?paint():clearInterval(ticker),1000);
    poll();

    const post=(path,data)=>write('/api/remote/'+path,{method:'POST',headers:radioHeaders(),body:JSON.stringify(data)});
    let leaseUntil=0, command=0;
    root.querySelectorAll('[data-key]').forEach(b=>b.onclick=async()=>{
        const id=++command, label=b.textContent, resume=label==='Resume';
        notice.textContent=label+'…';
        try {
            if(Date.now()>=leaseUntil){
                const lease=await post('session',{client,source:'fb0'});
                if(lease.readonly) throw Error('Remote is read-only');
                leaseUntil=Date.now()+10000;
            }
            await post('input',{client,control:resume?'back':b.dataset.key,phase:b.dataset.skip||resume?'long':'short',sequence:++sequence});
            if(id!==command)return;
            notice.textContent=label+' sent';
            if(b.dataset.key==='pause'||b.dataset.skip||resume){
                for(const delay of [400,700,1200,1800]){
                    await new Promise(resolve=>setTimeout(resolve,delay));
                    if(id!==command||!root.isConnected)return;
                    const data=await load('/api/podcasts/now.json',{cache:'no-store'});
                    if(id!==command)return;
                    current=data;paint();
                    if(b.dataset.key!=='pause')break;
                    if(data.state==='PAUSED'){notice.textContent='Paused';return;}
                }
                if(b.dataset.key==='pause')notice.textContent='Pause not confirmed. Check the Radio.';
            }
        } catch(e){leaseUntil=0;if(id===command)notice.textContent=e.message;}
    });
    let selection=0;
    async function select(show,selected,attempt=0) {
        const version=++selection;
        root.querySelectorAll('.shelf button').forEach(b=>b.setAttribute('aria-pressed',String(b===selected)));
        root.querySelector('h3').textContent=show.title;
        const list=root.querySelector('.episodes');
        list.replaceChildren();
        list.textContent='Loading episodes…';
        let rows;
        try{
            if(show.id){
                const catalog=await load('/api/podcasts/feed-'+encodeURIComponent(show.id)+'.json',{cache:'no-store'});
                if(catalog.feed===show.url)rows=catalog.episodes;
            }
        }catch{}
        if(!rows && show.cover){
            try{rows=await load('/api/podcasts/'+show.cover+'.json',{cache:'no-store'})}catch{}
        }
        if(version!==selection || !root.isConnected)return;
        if(!Array.isArray(rows)){
            if(attempt>=12){list.textContent='The Radio could not read this feed yet. Check the RSS address and tap the show to retry.';return;}
            list.textContent='Waiting for the Radio to read this RSS feed…';
            setTimeout(()=>{if(version===selection && root.isConnected)select(show,selected,attempt+1)},10000);
            return;
        }
        const episodes=rows.filter(e=>playableEpisode({...e,episodeFileExtension:'mp3'})).slice(0,10);
        list.textContent=episodes.length?'':'This feed has no playable MP3 episodes.';
        for (const e of episodes) {
            const b=document.createElement('button'), text=document.createElement('span'), small=document.createElement('small'), icon=document.createElement('b');
            b.className='episode'; b.setAttribute('aria-label','Play '+e.trackName);
            text.textContent=e.trackName;
            const date=new Date(e.date);
            small.textContent=[isNaN(date)?'':date.toLocaleDateString(undefined,{month:'short',day:'numeric',year:'numeric'}),e.duration?Math.round(e.duration/60000)+' min':''].filter(Boolean).join(' · ');
            icon.textContent='▶'; text.append(small);
            const img=artwork(e.cover,e.image);
            if(show.cover && e.cover===show.cover && e.image!==show.image && /^https:/.test(e.image)){img.onerror=()=>{img.onerror=null;img.src='/podart/'+show.cover+'-200.jpg'};img.src=e.image;}
            b.append(img,text,icon);
            b.onclick=async()=>{
                if (busy) return;
                busy=true; b.disabled=true; icon.textContent='…';
                try {
                    await sendEpisode({...e,episodeFileExtension:'mp3'});
                    notice.textContent='Sent '+e.trackName+'. Check that phone sharing is enabled on the Radio.';
                    icon.textContent='✓';
                } catch(err){notice.textContent=err.message;icon.textContent='!';}
                finally {busy=false;b.disabled=false;setTimeout(()=>icon.textContent='▶',3500);}
            };
            list.append(b);
        }
    }
    for(const show of shows){
        const b=document.createElement('button');
        b.append(artwork(show.cover,show.image),show.title);
        b.dataset.feed=show.url;
        b.onclick=()=>select(show,b);
        root.querySelector('.shelf').append(b);
    }
    if(shows.length){
        const buttons=[...root.querySelectorAll('.shelf button')];
        (buttons.find(b=>b.dataset.feed===preferredFeed)||buttons[0]).click();
    }
    else notice.textContent='No matching subscriptions. Open Standalone Radio to add a feed.';
}

async function stations() {
    radioConfig = await write(url.stations);
    const a = radioConfig.stations;
    app.innerHTML = '<div class="page-title"><h2>Standalone Radio</h2><p>Manage stations on extended storage. Revision ' + esc(radioConfig.revision) + '.</p></div><div class="toolbar"><button id="vin-open">VINdication</button><button id="share-episode">Play shared episode</button><button id="podcast-add">Add Podcast</button><button id="station-add">Add Station</button><a class="button" href="/remote">Control Radio</a><label class="button">Import <input id="station-import" type="file" accept=".json,.csv" hidden></label><select id="import-mode"><option value="replace">Replace import</option><option value="merge">Merge import</option></select><a class="button" id="export-json">Export JSON</a><a class="button" id="export-csv">Export CSV</a></div><div id="radio-message"></div><section class="card"><h3>Stations</h3>' + (a.length ? '<div class="table-wrap"><table class="station-table"><thead><tr><th>Logo</th><th>Name</th><th>Type</th><th>Description</th><th>Stream URL</th><th>Codec</th><th>Status</th><th>Actions</th></tr></thead><tbody>' + a.map((x, i) => '<tr><td>' + (x.logoUrl ? '<img class="station-logo" src="' + esc(x.logoUrl) + '" alt="">' : x.logoFile ? '<span class="badge">Local</span>' : '—') + '</td><td><strong>' + esc(x.name) + '</strong></td><td>' + (x.type === 'opml' ? 'RSS / OPML' : x.description === '[Podcast MP3]' ? 'MP3 episode' : 'Station') + '</td><td>' + esc(x.description) + '</td><td><span class="url-cell" title="' + esc(x.streamUrl) + '">' + esc(x.streamUrl) + '</span></td><td>' + (x.type === 'opml' ? '?' : esc(x.codec)) + '</td><td><button data-toggle="' + i + '" class="badge ' + (x.enabled ? '' : 'off') + '">' + (x.enabled ? 'Enabled' : 'Disabled') + '</button></td><td class="actions"><button data-up="' + i + '">↑</button><button data-down="' + i + '">↓</button><button data-edit="' + i + '">Edit</button><button data-test="' + i + '">Test</button><button class="danger" data-delete="' + i + '">Delete</button></td></tr>').join('') + '</tbody></table></div>' : '<div class="station-empty"><p>No stations configured yet.</p><button id="station-empty-add">Add your first station</button></div>') + '</section><p class="muted">Exports reference logo filenames; image bytes are not included. Local artwork takes precedence over external artwork. Stream diagnostics are disabled on this build for network safety.</p>';

    document.querySelector('#vin-open').onclick = vinPage;
    document.querySelector('#share-episode').onclick = shareEpisodePage;
    document.querySelector('#podcast-add').onclick = () => editStation(null, true);
    document.querySelector('#station-add').onclick = () => editStation();
    document.querySelector('#station-empty-add')?.addEventListener('click', () => editStation());
    document.querySelector('#station-import').onchange = async e => {
        try {
            if (e.target.files[0]) await importStations(e.target.files[0], document.querySelector('#import-mode').value)
        } catch (x) {
            const m = document.querySelector('#radio-message');
            m.className = 'notice error';
            m.textContent = x.message
        }
    };
    for (const [id, fmt] of [
            ['export-json', 'json'],
            ['export-csv', 'csv']
        ]) document.querySelector('#' + id).onclick = async e => {
        e.preventDefault();
        const r = await fetch(url.radio + '/export?format=' + fmt);
        if (r.status === 401) {
            pairingPage();
            return
        }
        if (!r.ok) {
            const j = await r.json().catch(() => ({}));
            alert(j.error || 'Export failed');
            return
        }
        const b = await r.blob(),
            a = document.createElement('a');
        a.href = URL.createObjectURL(b);
        a.download = 'stations.' + fmt;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000)
    };

    app.querySelectorAll('[data-edit]').forEach(b => b.onclick = () => editStation(a[+b.dataset.edit]));
    app.querySelectorAll('[data-up]').forEach(b => b.onclick = () => reorderStation(+b.dataset.up, -1));
    app.querySelectorAll('[data-down]').forEach(b => b.onclick = () => reorderStation(+b.dataset.down, 1));
    app.querySelectorAll('[data-toggle]').forEach(b => b.onclick = async () => {
        const x = a[+b.dataset.toggle];
        await write(url.stations + '/' + encodeURIComponent(x.id), {
            method: 'PUT',
            headers: radioHeaders(),
            body: JSON.stringify({
                ...x,
                expectedRevision: radioConfig.revision,
                enabled: !x.enabled
            })
        });
        stations()
    });
    app.querySelectorAll('[data-delete]').forEach(b => b.onclick = async () => {
        const x = a[+b.dataset.delete];
        if (confirm('Delete ' + x.name + '? Uploaded logos are retained if they may be shared.')) {
            await write(url.stations + '/' + encodeURIComponent(x.id), {
                method: 'DELETE',
                headers: radioHeaders(),
                body: JSON.stringify({
                    expectedRevision: radioConfig.revision
                })
            });
            stations()
        }
    });
    app.querySelectorAll('[data-test]').forEach(b => b.onclick = () => alert('Stream testing is disabled on this build for network safety.'))
}

async function show(p) {
    if (window.vpnPageCleanup) window.vpnPageCleanup();
    if (window.firmwarePageCleanup) window.firmwarePageCleanup();
    if (window.remotePageCleanup) window.remotePageCleanup();
    if (window.logsPageCleanup) window.logsPageCleanup();
    if (window.performancePageCleanup) window.performancePageCleanup();
    tabs.querySelectorAll('button').forEach(b => b.classList.toggle('active', b.dataset.page === p));
    app.innerHTML = '<div class="loading">Loading...</div>';
    try {
        await ({
            overview,
            settings,
            stations,
            podcasts: podcastShelf,
            vin: async()=>{radioConfig=await load(url.stations);vinPage()},
            applets,
            remote: window.remotePage,
            logs: window.logsPage,
            performance: window.performancePage,
            firmware: window.firmwarePage,
            vpn: window.vpnPage
        } [p] || overview)();
        if (p === 'stations' && radioConfig?.storageAvailable === false) {
            app.insertAdjacentHTML('afterbegin', '<div class="notice error">Station configuration storage is unavailable.</div>');
            app.querySelectorAll('#station-add,#station-empty-add,#station-import,[data-edit],[data-delete],[data-toggle],[data-up],[data-down]').forEach(x => x.disabled = true)
        }
    } catch (e) {
        app.innerHTML = '<div class="notice error">Could not load this page: ' + esc(e.message) + '</div>'
    }
}

async function initAuthenticated() {
    tabs.hidden = false;
    tabs.querySelector('[data-page="stations"]')?.remove();
    tabs.querySelector('[data-page="podcasts"]')?.remove();
    const a = await load(url.installed);
    if (a.some(x => x.id === 'standalone-radio' && x.installed && x.supported)) tabs.insertAdjacentHTML('beforeend', '<button data-page="stations">Standalone Radio</button><button data-page="podcasts">Podcasts</button>');
    tabs.onclick = e => {
        const b = e.target.closest('button');
        if (b) {
            const p = b.dataset.page;
            if (history.replaceState) history.replaceState(null, '', p === 'remote' ? '/remote' : p === 'podcasts' ? '/#podcasts' : '/');
            show(p)
        }
    };
    window.onhashchange = () => {
        if (location.hash.startsWith('#episode=')) shareEpisodePage();
    };
    if (location.hash.startsWith('#episode=')) return shareEpisodePage();
    if(location.hash==='#vin')return show('vin');
    show(['#player','#podcasts'].includes(location.hash) ? 'podcasts' : location.hash === '#vpn' ? 'vpn' : location.pathname === '/remote' || location.hash === '#remote' ? 'remote' : 'overview')
}

async function init() {
    try {
        const a = await load('/api/auth/status');
        if (a.authenticated) await initAuthenticated();
        else pairingPage()
    } catch (e) {
        pairingPage(e.message)
    }
}

init();