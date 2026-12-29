// The simple panel (web/panel/): lists and changes this server's computers through the
// gateway's /api/desktops routes. Plain script, no library, no build. Text is set with
// textContent only (names come from users).
(function () {
    'use strict';

    var list = document.getElementById('list');
    var empty = document.getElementById('empty');
    var statusLine = document.getElementById('status');
    var errorLine = document.getElementById('error');
    var createForm = document.getElementById('create');
    var nameInput = document.getElementById('new-name');
    var kindInput = document.getElementById('new-kind');
    var tierInput = document.getElementById('new-tier');
    var signOut = document.getElementById('signout');

    var TIER_NAMES = { standard: 'Standard', pro: 'Pro', max: 'Max' };
    var busy = false;

    function say(text) {
        errorLine.hidden = true;
        statusLine.textContent = text || '';
    }

    function fail(text) {
        statusLine.textContent = '';
        errorLine.textContent = text;
        errorLine.hidden = false;
    }

    function goToSignIn() {
        window.location.href = '/login?next=' + encodeURIComponent('/panel');
    }

    // One call to the gateway. 401 means the session ended: back to the sign-in page.
    // Any other failure becomes a message the person can act on.
    function call(method, path, body) {
        var opts = { method: method, credentials: 'same-origin', headers: {} };
        if (body !== undefined) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        return fetch(path, opts).then(function (r) {
            if (r.status === 401) { goToSignIn(); throw new Error('You are signed out.'); }
            return r.json().catch(function () { return {}; }).then(function (data) {
                if (r.ok) return data;
                var detail = data && data.error ? ' ' + data.error : '';
                if (r.status === 402) throw new Error('Not enough balance for this.' + detail);
                if (r.status === 409) throw new Error('This computer is busy right now. Try again in a minute.' + detail);
                if (r.status === 503) throw new Error('The server cannot do this right now.' + detail);
                if (r.status === 404) throw new Error('This computer no longer exists.' + detail);
                throw new Error('The action failed (HTTP ' + r.status + ').' + detail);
            });
        });
    }

    function statusText(d) {
        if (d.building) return 'Building';
        if (d.status === 'running') return d.ready ? 'Running, ready' : 'Running, starting';
        if (d.status === 'stopped') return 'Stopped';
        if (d.status === 'creating') return 'Creating';
        return d.status ? d.status.charAt(0).toUpperCase() + d.status.slice(1) : 'Unknown';
    }

    function sizeText(d) {
        var r = d.resources;
        if (!r || typeof r.cpus !== 'number') return TIER_NAMES[d.tier] || d.tier || '';
        return (TIER_NAMES[d.tier] || 'Custom') + ': ' + r.cpus + ' CPU, ' + r.memoryGb + ' GB memory, ' + r.diskGb + ' GB disk';
    }

    function button(label, aria, onClick, cls) {
        var b = document.createElement('button');
        b.type = 'button';
        b.textContent = label;
        b.setAttribute('aria-label', aria);
        if (cls) b.className = cls;
        b.addEventListener('click', onClick);
        return b;
    }

    function act(msg, path, method, confirmText) {
        if (busy) return;
        if (confirmText && !window.confirm(confirmText)) return;
        busy = true;
        say(msg);
        call(method, path).then(function () {
            busy = false;
            return load();
        }).catch(function (e) {
            busy = false;
            fail(e.message);
            load();
        });
    }

    function row(d) {
        var li = document.createElement('li');
        li.className = 'item';

        var head = document.createElement('div');
        head.className = 'item-head';
        var name = document.createElement('strong');
        name.textContent = d.name;
        var state = document.createElement('span');
        state.className = 'badge';
        state.textContent = statusText(d);
        head.appendChild(name);
        head.appendChild(state);

        var size = document.createElement('p');
        size.className = 'help';
        size.textContent = sizeText(d);

        var actions = document.createElement('div');
        actions.className = 'actions';
        var open = document.createElement('a');
        open.href = d.url || ('/d/' + d.id);
        open.textContent = 'Open';
        open.setAttribute('aria-label', 'Open ' + d.name);
        open.className = 'button-link';
        actions.appendChild(open);
        if (d.status === 'running') {
            actions.appendChild(button('Stop', 'Stop ' + d.name, function () {
                act('Stopping ' + d.name + '…', '/api/desktops/' + d.id + '/stop', 'POST');
            }, 'ghost'));
        } else {
            actions.appendChild(button('Start', 'Start ' + d.name, function () {
                act('Starting ' + d.name + '…', '/api/desktops/' + d.id + '/start', 'POST');
            }, 'ghost'));
        }
        actions.appendChild(button('Delete', 'Delete ' + d.name, function () {
            act('Deleting ' + d.name + '…', '/api/desktops/' + d.id, 'DELETE',
                'Delete ' + d.name + '? Its files are deleted too. This cannot be undone.');
        }, 'danger'));

        li.appendChild(head);
        li.appendChild(size);
        li.appendChild(actions);
        return li;
    }

    function load() {
        return call('GET', '/api/desktops').then(function (data) {
            var items = (data && data.desktops) || [];
            // The list only repeats the last answer about "ready", so a running computer is asked
            return Promise.all(items.map(function (d) {
                if (d.status !== 'running' || d.building) return d;
                return call('GET', '/api/desktops/' + d.id + '/state')
                    .then(function (s) { d.ready = s.ready; return d; }, function () { return d; });
            }));
        }).then(function (items) {
            list.textContent = '';
            items.forEach(function (d) { list.appendChild(row(d)); });
            empty.hidden = items.length > 0;
        }).catch(function (e) {
            fail(e.message);
        });
    }

    createForm.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var name = nameInput.value.trim();
        if (!name) { fail('Give the computer a name.'); nameInput.focus(); return; }
        if (busy) return;
        busy = true;
        say('Creating ' + name + '…');
        call('POST', '/api/desktops', { name: name, kind: kindInput.value, tier: tierInput.value }).then(function () {
            busy = false;
            nameInput.value = '';
            say('Created ' + name + '. It is being built; this can take a few minutes.');
            return load();
        }).catch(function (e) {
            busy = false;
            fail(e.message);
        });
    });

    signOut.addEventListener('click', function () {
        call('POST', '/api/logout').catch(function () { /* the cookie is cleared by the server anyway */ })
            .then(function () { window.location.href = '/login'; });
    });

    load();
    // Refresh while the page is open (the building state changes by itself)
    setInterval(function () { if (!document.hidden && !busy) load(); }, 10000);
})();
